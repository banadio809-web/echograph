"""Unified run receipt (roadmap section 9, milestone 2).

One versioned, schema-validated receipt for a complete run, written as
run_receipt.json next to pipeline_summary.json / run_manifest.json.
Validation is fail-closed: a receipt that cannot be built or does not
validate against schema/run_receipt.schema.json raises
ReceiptValidationError, and the pipeline marks the run incomplete
instead of leaving a partial summary that looks complete.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

__all__ = [
    "RECEIPT_SCHEMA_VERSION", "ReceiptValidationError", "build_run_receipt",
    "validate_receipt", "load_receipt_schema", "policy_file_hashes",
    "write_run_receipt",
]

RECEIPT_SCHEMA_VERSION = "1.0.0"
_STAGE_ORDER = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
_STAGE_STATUSES = {"succeeded", "failed", "skipped", "not_applicable"}
_SHA256_RE = __import__("re").compile(r"^[0-9a-f]{64}$")


class ReceiptValidationError(RuntimeError):
    """Raised when a required run receipt cannot be produced or validated."""


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _receipt_schema_path() -> Path:
    return _repo_root() / "schema" / "run_receipt.schema.json"


def load_receipt_schema() -> dict[str, Any]:
    path = _receipt_schema_path()
    if not path.is_file():
        raise ReceiptValidationError("Run receipt schema missing: " + str(path))
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiptValidationError("Run receipt schema unreadable: " + str(exc)) from exc
    if not isinstance(doc, dict):
        raise ReceiptValidationError("Run receipt schema must be a JSON object.")
    return doc


def validate_receipt(receipt: dict[str, Any]) -> None:
    """Fail-closed validation: schema subset validator plus manual invariants
    the subset validator cannot express (hash shape, stage vocabulary)."""
    if not isinstance(receipt, dict):
        raise ReceiptValidationError("Run receipt must be a JSON object.")
    from policies.loader import PolicyValidationError, validate_against_schema
    try:
        validate_against_schema(receipt, load_receipt_schema(), label="run receipt")
    except PolicyValidationError as exc:
        raise ReceiptValidationError(str(exc)) from exc
    if receipt.get("schema_version") != RECEIPT_SCHEMA_VERSION:
        raise ReceiptValidationError("Unsupported run receipt schema version: " + repr(receipt.get("schema_version")))
    stages = receipt.get("stages") or {}
    if set(stages) != set(_STAGE_ORDER):
        raise ReceiptValidationError("Run receipt stages must cover exactly cog1..cog6; got " + repr(sorted(stages)))
    for name, status in stages.items():
        if status not in _STAGE_STATUSES:
            raise ReceiptValidationError("Stage " + name + " has invalid receipt status " + repr(status))
    hashes = (receipt.get("policy") or {}).get("file_hashes") or {}
    if not hashes:
        raise ReceiptValidationError("Run receipt policy.file_hashes must not be empty.")
    for name, digest in hashes.items():
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ReceiptValidationError("Policy file hash for " + repr(name) + " is not a SHA-256 hex digest.")
    if not isinstance(receipt.get("degraded"), bool):
        raise ReceiptValidationError("Run receipt degraded must be a boolean.")
    if receipt["degraded"] and not receipt.get("degraded_reasons"):
        raise ReceiptValidationError("Degraded run receipt must carry degraded_reasons.")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def policy_file_hashes(policy_dir: Path) -> tuple[str, dict[str, str]]:
    """Return (policy manifest schema_version, {policy name: sha256}) for every
    policy registered in policies/manifest.json under policy_dir."""
    pdir = Path(policy_dir)
    if not pdir.is_dir():
        raise ReceiptValidationError("Policy directory missing for receipt: " + str(pdir))
    from policies.loader import PolicyLoadError, load_policy_manifest
    try:
        manifest = load_policy_manifest(pdir)
    except PolicyLoadError as exc:
        raise ReceiptValidationError("Policy manifest unreadable for receipt: " + str(exc)) from exc
    entries = manifest.get("policies") or {}
    if not isinstance(entries, dict) or not entries:
        raise ReceiptValidationError("Policy manifest registers no policies.")
    hashes: dict[str, str] = {}
    for name, entry in entries.items():
        rel = str((entry or {}).get("file") or "")
        if not rel:
            raise ReceiptValidationError("Policy " + repr(name) + " has no file in the manifest.")
        parts = Path(rel).parts
        candidates = []
        if parts and parts[0] == "policies":
            candidates.append(pdir.joinpath(*parts[1:]))
        candidates.append(pdir / rel)
        candidates.append(pdir / Path(rel).name)
        found = next((c for c in candidates if c.is_file()), None)
        if found is None:
            raise ReceiptValidationError("Registered policy file missing for receipt: " + repr(name) + " (" + rel + ")")
        hashes[str(name)] = _sha256_file(found)
    manifest_path = pdir / "manifest.json"
    if manifest_path.is_file():
        hashes["policy-manifest"] = _sha256_file(manifest_path)
    return str(manifest.get("schema_version") or ""), hashes


def _resolve(out_dir: Path, value: Any) -> Path:
    p = Path(str(value or ""))
    return p if p.is_absolute() else (out_dir / p)


def _read_json_file(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiptValidationError("Cannot read receipt source artifact " + str(path) + ": " + str(exc)) from exc
    if not isinstance(doc, dict):
        raise ReceiptValidationError("Receipt source artifact must be a JSON object: " + str(path))
    return doc


def _int_or_none(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _stage_receipt_status(record: dict[str, Any], stage: str, stop_after: str) -> str:
    raw = str(record.get("status") or "pending")
    if raw == "succeeded":
        return "succeeded"
    if raw == "failed":
        return "failed"
    if raw == "incomplete":
        # Executed to completion of its work but with partial/unresolved
        # items; surfaced via partial_failures/unresolved, not as failure.
        return "succeeded"
    if raw == "running":
        return "failed"
    # pending / skipped after finalize
    try:
        beyond = _STAGE_ORDER.index(stage) > _STAGE_ORDER.index(stop_after) if stop_after in _STAGE_ORDER else False
    except ValueError:
        beyond = False
    return "not_applicable" if beyond else "skipped"


def _cog4_section(summary: dict[str, Any], stages_status: dict[str, str], out_dir: Path) -> dict[str, Any]:
    chain = {}
    summary_chain = summary.get("receipt_chain") or {}
    if isinstance(summary_chain, dict) and isinstance(summary_chain.get("cog4_gates"), dict):
        chain = dict(summary_chain["cog4_gates"])
    if stages_status.get("cog4") in ("skipped", "not_applicable"):
        return {"gate_decisions": {}, "ledger_reason_codes": {}, "chain": chain}
    artifacts = summary.get("artifacts") or {}
    kills: dict[str, int] = {}
    cog4_summary_path = str(artifacts.get("cog4_summary") or "")
    if cog4_summary_path:
        doc = _read_json_file(_resolve(out_dir, cog4_summary_path))
        raw = doc.get("kills_by_gate") or {}
        if isinstance(raw, dict):
            kills = {str(k): int(v) for k, v in raw.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    reason_codes: dict[str, int] = {}
    db_path = str(artifacts.get("cog4_db") or "")
    if not db_path or not _resolve(out_dir, db_path).is_file():
        raise ReceiptValidationError("Cog4 ran but its gates.db artifact is missing; cannot receipt gate decisions.")
    try:
        conn = sqlite3.connect("file:" + str(_resolve(out_dir, db_path)) + "?mode=ro", uri=True)
        try:
            rows = conn.execute("SELECT gate_id, reason_code, COUNT(*) FROM receipts GROUP BY gate_id, reason_code").fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ReceiptValidationError("Cannot read Cog4 gate ledger for receipt: " + str(exc)) from exc
    for gate_id, reason_code, count in rows:
        reason_codes[str(gate_id) + ":" + str(reason_code)] = int(count)
        kills.setdefault(str(gate_id), 0)
    return {"gate_decisions": kills, "ledger_reason_codes": reason_codes, "chain": chain}


def _cog6_section(summary: dict[str, Any], stages_status: dict[str, str], out_dir: Path) -> dict[str, Any]:
    counts = summary.get("counts") or {}
    stages = summary.get("stages") or {}
    cog6_stage = stages.get("cog6") if isinstance(stages.get("cog6"), dict) else {}
    if stages_status.get("cog6") in ("skipped", "not_applicable"):
        return {"dedupe_groups": {}, "selected_survivors": [], "exported_findings": {"count": 0, "packets_written_count": 0, "packets_written": []}}
    artifacts = summary.get("artifacts") or {}
    dedupe_doc: dict[str, Any] = {}
    dedupe_path = str(artifacts.get("dedupe_summary") or "")
    if dedupe_path and _resolve(out_dir, dedupe_path).is_file():
        dedupe_doc = _read_json_file(_resolve(out_dir, dedupe_path))
    selected: list[str] = []
    survivors_path = str(artifacts.get("survivors_jsonl") or "")
    if survivors_path:
        path = _resolve(out_dir, survivors_path)
        if path.is_file():
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ReceiptValidationError("Cog6 survivors artifact is not valid JSONL: " + str(exc)) from exc
                if isinstance(row, dict):
                    fid = row.get("finding_id") or row.get("id") or row.get("candidate_id")
                    if fid:
                        selected.append(str(fid))
    if not dedupe_doc and counts.get("dedupe_verdicts") is None and stages_status.get("cog6") == "succeeded":
        raise ReceiptValidationError("Cog6 ran but its dedupe summary artifact is missing.")
    decision = dedupe_doc.get("decision") if isinstance(dedupe_doc.get("decision"), dict) else {}
    groups: dict[str, Any] = {
        "verdict_counts": dict(counts.get("dedupe_verdicts") or cog6_stage.get("dedupe_verdicts") or {}),
        "unknown_reasons": dict(counts.get("dedupe_unknown_reasons") or cog6_stage.get("dedupe_unknown_reasons") or {}),
    }
    if decision:
        groups["decision"] = decision
    packets = [str(p) for p in (dedupe_doc.get("packets_written") or [])]
    return {
        "dedupe_groups": groups,
        "selected_survivors": selected,
        "exported_findings": {
            "count": _int_or_none(dedupe_doc.get("findings_count")) or _int_or_none(cog6_stage.get("findings_count")) or 0,
            "packets_written_count": _int_or_none(cog6_stage.get("packets_written_count")) or len(packets),
            "packets_written": packets,
        },
    }


def build_run_receipt(summary: dict[str, Any], manifest: dict[str, Any], out_dir: Path, policy_dir: Path) -> dict[str, Any]:
    """Assemble the unified receipt from the finalized summary + run manifest."""
    if not isinstance(manifest, dict) or not manifest.get("run_id"):
        raise ReceiptValidationError("Run manifest missing run_id; cannot build receipt.")
    counts = summary.get("counts") or {}
    stages = summary.get("stages") or {}
    manifest_stages = manifest.get("stages") or {}
    stop_after = str(summary.get("stop_after") or (manifest.get("execution") or {}).get("stop_after") or "cog6")
    stages_status = {
        name: _stage_receipt_status(manifest_stages.get(name) or {}, name, stop_after)
        for name in _STAGE_ORDER
    }
    manifest_version, hashes = policy_file_hashes(policy_dir)
    cog2_stage = stages.get("cog2") if isinstance(stages.get("cog2"), dict) else {}
    policy_version = cog2_stage.get("policy_version")
    if policy_version is None and isinstance(manifest_stages.get("cog2"), dict):
        policy_version = (manifest_stages["cog2"].get("coverage") or {}).get("policy_version")

    cog3_stage = stages.get("cog3") if isinstance(stages.get("cog3"), dict) else {}
    degraded = bool(summary.get("degraded"))
    if cog3_stage:
        engine = cog3_stage.get("engine")
        bridge = cog3_stage.get("php_bridge") if isinstance(cog3_stage.get("php_bridge"), dict) else {}
        parser = {
            "mode": "degraded_fallback" if degraded else "canonical_bridge",
            "status": "succeeded" if engine else "failed",
            "engine": str(engine) if engine else None,
            "parser_version": str(bridge.get("parser_version")) if bridge.get("parser_version") else None,
            "bridge_status": str(cog3_stage.get("status") or bridge.get("status")) if (cog3_stage.get("status") or bridge.get("status")) else None,
        }
    else:
        parser = {"mode": "not_run", "status": "not_applicable", "engine": None, "parser_version": None, "bridge_status": None}

    def entering(stage: str) -> Any:
        if stages_status.get(stage) in ("skipped", "not_applicable"):
            return None
        source = {
            "cog1": 0,
            "cog2": _int_or_none(counts.get("files_ingested")),
            "cog3": _int_or_none(counts.get("files_ingested")),
            "cog4": _int_or_none(counts.get("graph_paths")),
            "cog5": _int_or_none(counts.get("open_paths_after_cog4")),
            "cog6": _int_or_none(counts.get("survivor_verdicts")),
        }
        return source.get(stage)

    candidate_counts = {name: entering(name) for name in _STAGE_ORDER}

    cog5_stage = stages.get("cog5") if isinstance(stages.get("cog5"), dict) else {}
    cog5_decisions: dict[str, Any] = {}
    if stages_status.get("cog5") == "succeeded":
        cog5_decisions = {
            "survivors": _int_or_none(counts.get("survivor_verdicts")) or 0,
            "disproved_killed": _int_or_none(counts.get("kill_verdicts")) or 0,
            "review_parked": _int_or_none(counts.get("review_parked")) or 0,
            "paths_processed": _int_or_none(cog5_stage.get("paths_processed")) or 0,
            "errors": _int_or_none(cog5_stage.get("errors_count")) or 0,
        }
    cog5 = {
        "triage_mode": str(summary.get("triage_mode")) if stages_status.get("cog5") == "succeeded" and summary.get("triage_mode") else None,
        "decisions": cog5_decisions,
    }

    warnings: list[str] = []
    seen: set[str] = set()
    for w in list(manifest.get("warnings") or []):
        if str(w) not in seen:
            seen.add(str(w)); warnings.append(str(w))
    for name in _STAGE_ORDER:
        rec = manifest_stages.get(name) or {}
        for w in list(rec.get("warnings") or []):
            if str(w) not in seen:
                seen.add(str(w)); warnings.append(str(w))

    partial: list[str] = []
    for name in _STAGE_ORDER:
        if str((manifest_stages.get(name) or {}).get("status")) == "incomplete":
            partial.append(name + ": incomplete")
    if degraded:
        partial.append("cog3: degraded parser fallback")
    chain = summary.get("receipt_chain") if isinstance(summary.get("receipt_chain"), dict) else dict(manifest.get("receipt_chain") or {})
    if isinstance(chain, dict) and chain.get("ok") is False:
        partial.append("receipt_chain: " + str(chain.get("status") or "CHAIN_ERROR"))

    unresolved: list[str] = []
    dedupe_verdicts = counts.get("dedupe_verdicts") or {}
    if isinstance(dedupe_verdicts, dict) and dedupe_verdicts.get("DEDUPE_UNKNOWN"):
        unresolved.append("cog6 dedupe UNKNOWN x" + str(dedupe_verdicts["DEDUPE_UNKNOWN"]))
    review = _int_or_none(counts.get("review_parked"))
    if review:
        unresolved.append("cog5 review_parked x" + str(review))
    cog5_errors = _int_or_none(cog5_stage.get("errors_count")) if cog5_stage else None
    if cog5_errors:
        unresolved.append("cog5 errors x" + str(cog5_errors))

    raw_status = str(manifest.get("status") or "incomplete")
    status = raw_status if raw_status in ("completed", "failed") else "incomplete"
    plugin = manifest.get("plugin") or {}
    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "run_id": str(manifest.get("run_id")),
        "target": {
            "slug": str(plugin.get("slug") or summary.get("plugin_slug") or ""),
            "version": str(plugin.get("version") or summary.get("plugin_version") or ""),
            "source_sha256": str(plugin.get("source_sha256") or ""),
            "workspace_sha256": str(plugin.get("workspace_sha256") or ""),
        },
        "started_at": str(manifest.get("created_at") or ""),
        "finished_at": str(manifest.get("updated_at") or ""),
        "status": status,
        "stop_after": stop_after or None,
        "offline": bool(summary.get("offline", (manifest.get("execution") or {}).get("offline", True))),
        "policy": {
            "manifest_version": manifest_version,
            "policy_version": str(policy_version) if policy_version else None,
            "file_hashes": hashes,
        },
        "parser": parser,
        "degraded": degraded,
        "degraded_reasons": [str(r) for r in (summary.get("degraded_reasons") or [])],
        "stages": stages_status,
        "candidate_counts": candidate_counts,
        "cog4": _cog4_section(summary, stages_status, Path(out_dir)),
        "cog5": cog5,
        "cog6": _cog6_section(summary, stages_status, Path(out_dir)),
        "warnings": warnings,
        "partial_failures": partial,
        "unresolved": unresolved,
        "receipt_chain": dict(chain) if isinstance(chain, dict) else {},
    }
    if not receipt["started_at"] or not receipt["finished_at"]:
        raise ReceiptValidationError("Run receipt requires manifest created_at and updated_at timestamps.")
    validate_receipt(receipt)
    return receipt


def write_run_receipt(summary: dict[str, Any], manifest: dict[str, Any], out_dir: Path, policy_dir: Path) -> Path:
    """Build, validate (fail-closed), and write run_receipt.json; return its path."""
    receipt = build_run_receipt(summary, manifest, out_dir, policy_dir)
    target = Path(out_dir) / "run_receipt.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target
