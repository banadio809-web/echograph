"""Unified run receipt (roadmap section 9, milestone 2) — S7 CONTRACT.

run_receipt.json is the ONLY cross-stage chain of record for a run.
Its stage_chain (wp_audit_harness/receipt_chain.py) links each stage
entry to the previous by prev_hash and binds stage output artifact
digests. Per-cog hash chains (cog4 gates ledger, cog5 receipts,
PHP-bridge receipts) are COG-LOCAL integrity records only: they detect
tampering within one cog's own output and make no run-level claim.
Cog-local integrity != cross-stage/run integrity. Verification of a
run receipt is a real recomputation (hashes + prev_hash links +
artifact digests), never inferred from the file merely existing.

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
    "write_run_receipt", "build_not_applicable_receipt",
    "maintain_receipt_chain", "verify_run_receipt", "receipt_status",
    "load_receipt_status",
]

RECEIPT_SCHEMA_VERSION = "1.1.0"
_STAGE_ORDER = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
_STAGE_STATUSES = {"succeeded", "failed", "skipped", "not_applicable", "not_run"}
_SHA256_RE = __import__("re").compile(r"^[0-9a-f]{64}$")


class ReceiptValidationError(RuntimeError):
    """Raised when a required run receipt cannot be produced or validated."""


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _receipt_schema_path() -> Path:
    return _repo_root() / "schema" / "run_receipt.schema.json"


def load_receipt_schema() -> dict[str, Any]:
    """Receipt schema via the plane stamp+hash cache (S8)."""
    path = _receipt_schema_path()
    from policies.loader import load_schema_cached

    doc = load_schema_cached(path)
    if doc is None:
        raise ReceiptValidationError("Run receipt schema missing or unreadable: " + str(path))
    if not isinstance(doc, dict):
        raise ReceiptValidationError("Run receipt schema must be a JSON object.")
    return doc


def validate_receipt(receipt: dict[str, Any]) -> None:
    """Fail-closed validation: plane jsonschema check plus manual invariants
    the schema cannot express (hash shape, stage vocabulary)."""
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
    # pending / skipped after finalize: the receipt records a stage as
    # skipped ONLY when the run actually finalized past it. A stage left
    # pending on a single-stage resume (later execute_cog_stage will run
    # it) is "not_run" — the chain must not claim it executed, and must
    # not claim it was skipped either.
    if raw == "pending":
        return "not_run"
    try:
        beyond = _STAGE_ORDER.index(stage) > _STAGE_ORDER.index(stop_after) if stop_after in _STAGE_ORDER else False
    except ValueError:
        beyond = False
    return "not_applicable" if beyond else "skipped"


def _cog4_section(summary: dict[str, Any], stages_status: dict[str, str], out_dir: Path, manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    chain = {}
    summary_chain = summary.get("receipt_chain") or {}
    if isinstance(summary_chain, dict) and isinstance(summary_chain.get("cog4_gates"), dict):
        chain = dict(summary_chain["cog4_gates"])
    elif isinstance(manifest, dict):
        mc = manifest.get("receipt_chain") or {}
        if isinstance(mc, dict) and isinstance(mc.get("components"), dict) and isinstance(mc["components"].get("cog4_gates"), dict):
            chain = dict(mc["components"]["cog4_gates"])
    if stages_status.get("cog4") in ("skipped", "not_applicable", "not_run"):
        return {"gate_decisions": {}, "ledger_reason_codes": {}, "chain": chain}
    artifacts = dict(summary.get("artifacts") or {})
    if isinstance(manifest, dict):
        for _name, _ref in (manifest.get("artifacts") or {}).items():
            if isinstance(_ref, dict) and _ref.get("path"):
                artifacts.setdefault(_name, _ref["path"])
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


def _cog6_section(summary: dict[str, Any], stages_status: dict[str, str], out_dir: Path, manifest: dict[str, Any] | None = None) -> dict[str, Any]:
    counts = summary.get("counts") or {}
    stages = summary.get("stages") or {}
    cog6_stage = stages.get("cog6") if isinstance(stages.get("cog6"), dict) else {}
    if stages_status.get("cog6") in ("skipped", "not_applicable", "not_run"):
        return {"dedupe_groups": {}, "selected_survivors": [], "exported_findings": {"count": 0, "packets_written_count": 0, "packets_written": []}}
    artifacts = dict(summary.get("artifacts") or {})
    if isinstance(manifest, dict):
        for _name, _ref in (manifest.get("artifacts") or {}).items():
            if isinstance(_ref, dict) and _ref.get("path"):
                artifacts.setdefault(_name, _ref["path"])
    dedupe_doc: dict[str, Any] = {}
    dedupe_path = str(artifacts.get("dedupe_summary") or "")
    if dedupe_path and _resolve(out_dir, dedupe_path).is_file():
        dedupe_doc = _read_json_file(_resolve(out_dir, dedupe_path))
    selected: list[str] = []
    survivors_path = str(artifacts.get("survivors_jsonl") or artifacts.get("survivors_for_cog6") or artifacts.get("survivors_raw_jsonl") or "")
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
    _cov6 = {}
    if isinstance(manifest, dict):
        _cov6 = ((manifest.get("stages") or {}).get("cog6") or {}).get("coverage") or {}
    if not dedupe_doc and counts.get("dedupe_verdicts") is None and not _cov6 and stages_status.get("cog6") == "succeeded":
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
            "count": _int_or_none(dedupe_doc.get("findings_count")) or _int_or_none(cog6_stage.get("findings_count")) or _int_or_none(_cov6.get("findings")) or 0,
            "packets_written_count": _int_or_none(cog6_stage.get("packets_written_count")) or len(packets),
            "packets_written": packets,
        },
    }


def _cog4_open(manifest_stages: dict[str, Any]) -> Any:
    cov = ((manifest_stages.get("cog4") or {}).get("coverage") or {}) if isinstance(manifest_stages.get("cog4"), dict) else {}
    # single-stage cog4 payload open_count is not in coverage; cog5 coverage paths_bridged is open entering cog5
    cov5 = ((manifest_stages.get("cog5") or {}).get("coverage") or {}) if isinstance(manifest_stages.get("cog5"), dict) else {}
    v = _int_or_none(cov.get("open_count"))
    if v is not None:
        return v
    return _int_or_none(cov5.get("paths_bridged"))


def build_run_receipt(summary: dict[str, Any], manifest: dict[str, Any], out_dir: Path, policy_dir: Path, *, launcher: str | None = None) -> dict[str, Any]:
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
    # Manifest fallbacks (single-stage runs have no PipelineSummary): degraded
    # + parser identity live in manifest coverage cog3_php_bridge and the
    # cog3 stage coverage recorded by execute_cog_stage.
    _cov_all = manifest.get("coverage") or {}
    _bridge_cov = _cov_all.get("cog3_php_bridge") if isinstance(_cov_all.get("cog3_php_bridge"), dict) else {}
    _cog3_cov = ((manifest_stages.get("cog3") or {}).get("coverage") or {}) if isinstance(manifest_stages.get("cog3"), dict) else {}
    _cov_degraded = bool(_bridge_cov.get("degraded")) or _bridge_cov.get("degraded_label") == "degraded"
    degraded = bool(summary.get("degraded")) or _cov_degraded
    _degraded_reasons = [str(r) for r in (summary.get("degraded_reasons") or [])]
    if not _degraded_reasons:
        _degraded_reasons = [str(r) for r in (_bridge_cov.get("degraded_reasons") or [])]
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
    elif stages_status.get("cog3") in ("succeeded", "failed"):
        _engine = _cog3_cov.get("engine")
        parser = {
            "mode": "degraded_fallback" if degraded else "canonical_bridge",
            "status": "succeeded" if _engine else ("failed" if stages_status.get("cog3") == "failed" else "succeeded"),
            "engine": str(_engine) if _engine else None,
            "parser_version": str(_bridge_cov.get("parser_version") or _cog3_cov.get("php_bridge", {}).get("parser_version") if isinstance(_cog3_cov.get("php_bridge"), dict) else _bridge_cov.get("parser_version")) if (_bridge_cov.get("parser_version") or (isinstance(_cog3_cov.get("php_bridge"), dict) and _cog3_cov["php_bridge"].get("parser_version"))) else None,
            "bridge_status": str(_bridge_cov.get("status") or ( _cog3_cov.get("php_bridge") or {}).get("status")) if (_bridge_cov.get("status") or (isinstance(_cog3_cov.get("php_bridge"), dict) and _cog3_cov["php_bridge"].get("status"))) else None,
        }
    else:
        parser = {"mode": "not_run", "status": "not_applicable", "engine": None, "parser_version": None, "bridge_status": None}

    def _cov(stage_name: str) -> dict[str, Any]:
        rec = manifest_stages.get(stage_name) or {}
        return rec.get("coverage") or {} if isinstance(rec, dict) else {}

    def entering(stage: str) -> Any:
        if stages_status.get(stage) in ("skipped", "not_applicable"):
            return None
        source = {
            "cog1": 0,
            "cog2": _int_or_none(counts.get("files_ingested")) if _int_or_none(counts.get("files_ingested")) is not None else _int_or_none(_cov("cog1").get("included_php_files")),
            "cog3": _int_or_none(counts.get("files_ingested")) if _int_or_none(counts.get("files_ingested")) is not None else _int_or_none(_cov("cog1").get("included_php_files")),
            "cog4": _int_or_none(counts.get("graph_paths")) if _int_or_none(counts.get("graph_paths")) is not None else _int_or_none(_cov("cog4").get("candidates")),
            "cog5": _int_or_none(counts.get("open_paths_after_cog4")) if _int_or_none(counts.get("open_paths_after_cog4")) is not None else _int_or_none(_cov("cog4").get("candidates")) if False else _int_or_none((_cog4_open(manifest_stages))),
            "cog6": _int_or_none(counts.get("survivor_verdicts")) if _int_or_none(counts.get("survivor_verdicts")) is not None else _int_or_none(_cov("cog5").get("survivors")),
        }
        v = source.get(stage)
        return v

    candidate_counts = {name: entering(name) for name in _STAGE_ORDER}

    cog5_stage = stages.get("cog5") if isinstance(stages.get("cog5"), dict) else {}
    _cog5_cov = _cov("cog5")
    cog5_decisions: dict[str, Any] = {}
    if stages_status.get("cog5") == "succeeded":
        cog5_decisions = {
            "survivors": (_int_or_none(counts.get("survivor_verdicts")) if _int_or_none(counts.get("survivor_verdicts")) is not None else _int_or_none(_cog5_cov.get("survivors"))) or 0,
            "disproved_killed": (_int_or_none(counts.get("kill_verdicts")) if _int_or_none(counts.get("kill_verdicts")) is not None else _int_or_none(_cog5_cov.get("disproved"))) or 0,
            "review_parked": (_int_or_none(counts.get("review_parked")) if _int_or_none(counts.get("review_parked")) is not None else _int_or_none(_cog5_cov.get("review"))) or 0,
            "paths_processed": _int_or_none(cog5_stage.get("paths_processed")) or _int_or_none(_cog5_cov.get("paths_processed")) or 0,
            "errors": _int_or_none(cog5_stage.get("errors_count")) or _int_or_none(_cog5_cov.get("errors")) or 0,
        }
    _triage_mode = summary.get("triage_mode") or (manifest.get("execution") or {}).get("triage_mode")
    cog5 = {
        "triage_mode": str(_triage_mode) if stages_status.get("cog5") == "succeeded" and _triage_mode else None,
        "decisions": cog5_decisions,
    }

    warnings: list[str] = []
    seen: set[str] = set()
    for w in list(manifest.get("warnings") or []):
        if str(w) not in seen:
            seen.add(str(w))
            warnings.append(str(w))
    for name in _STAGE_ORDER:
        rec = manifest_stages.get(name) or {}
        for w in list(rec.get("warnings") or []):
            if str(w) not in seen:
                seen.add(str(w))
                warnings.append(str(w))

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
    if review is None:
        review = _int_or_none(_cog5_cov.get("review"))
    if review:
        unresolved.append("cog5 review_parked x" + str(review))
    cog5_errors = _int_or_none(cog5_stage.get("errors_count")) if cog5_stage else _int_or_none(_cog5_cov.get("errors"))
    if cog5_errors:
        unresolved.append("cog5 errors x" + str(cog5_errors))

    raw_status = str(manifest.get("status") or "incomplete")
    status = raw_status if raw_status in ("completed", "failed") else "incomplete"
    plugin = manifest.get("plugin") or {}
    _launcher = launcher or (manifest.get("execution") or {}).get("launcher") or "pipeline"
    _existing: dict[str, Any] | None = None
    try:
        _ep = Path(out_dir) / "run_receipt.json"
        if _ep.is_file():
            _doc = json.loads(_ep.read_text(encoding="utf-8"))
            if isinstance(_doc, dict) and str(_doc.get("run_id") or "") == str(manifest.get("run_id")):
                _existing = _doc
    except Exception:
        _existing = None
    _chain_block = maintain_receipt_chain(_existing, manifest, summary)
    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "stage_chain": _chain_block,
        "run_id": str(manifest.get("run_id")),
        "launcher": str(_launcher),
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
        "degraded_reasons": _degraded_reasons,
        "stages": stages_status,
        "candidate_counts": candidate_counts,
        "cog4": _cog4_section(summary, stages_status, Path(out_dir), manifest),
        "cog5": cog5,
        "cog6": _cog6_section(summary, stages_status, Path(out_dir), manifest),
        "warnings": warnings,
        "partial_failures": partial,
        "unresolved": unresolved,
        "receipt_chain": dict(chain) if isinstance(chain, dict) else {},
    }
    if not receipt["started_at"] or not receipt["finished_at"]:
        raise ReceiptValidationError("Run receipt requires manifest created_at and updated_at timestamps.")
    validate_receipt(receipt)
    return receipt


def write_run_receipt(summary: dict[str, Any], manifest: dict[str, Any], out_dir: Path, policy_dir: Path, *, launcher: str | None = None) -> Path:
    """Build, validate (fail-closed), and write run_receipt.json; return its path."""
    receipt = build_run_receipt(summary, manifest, out_dir, policy_dir, launcher=launcher)
    target = Path(out_dir) / "run_receipt.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(target)
    return target


def _recorded_status(raw: str) -> str:
    return {"succeeded": "succeeded", "incomplete": "succeeded", "failed": "failed", "skipped": "skipped"}.get(raw, "skipped")


def maintain_receipt_chain(existing: dict[str, Any] | None, manifest: dict[str, Any],
                           summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """S7: append/refresh stage_chain entries from the manifest, in order.

    Called by both builders (fresh-run _finalize_summary and the stage
    path). Entries are built from manifest stage statuses + artifact
    digests for stages that actually executed (status != pending).
    History is append-only: entries already recorded whose stage+digest
    still match are kept byte-identical; a changed stage appends a
    superseding entry. First entry prev_hash is genesis when the run
    started at cog1, else a mid_run:<stage> origin (honest partial).
    """
    from .receipt_chain import GENESIS_PREV_HASH, input_digest_for, make_entry, stage_artifact_digests
    stages_m = manifest.get("stages") or {}
    executed = [s for s in _STAGE_ORDER if str((stages_m.get(s) or {}).get("status")) not in ("pending", "skipped")]
    # S7 honesty: which stage started THIS invocation. On a resumed run the
    # orchestrator stamps manifest execution.entry_stage (and the summary
    # carries the same). A chain (re)built from scratch while resuming is a
    # mid-run chain even though earlier stages succeeded before it: only
    # stages from entry_stage onward are appended, and the origin says so.
    _exec = manifest.get("execution") or {}
    _entry = str((summary or {}).get("entry_stage") or _exec.get("entry_stage") or "")
    _mid_run_start = _entry in _STAGE_ORDER and _entry != "cog1"
    _degraded_reasons = [str(r) for r in ((summary or {}).get("degraded_reasons") or [])]
    prior = []
    origin = "manifest"
    if isinstance(existing, dict):
        _block = existing.get("stage_chain")
        if isinstance(_block, dict) and isinstance(_block.get("entries"), list):
            prior = list(_block["entries"])
            origin = str(_block.get("origin") or "manifest")
    chain = list(prior)
    # Order guard: never re-append a stage that already has an entry at
    # the tip lineage unless it is the tip itself being superseded. This
    # prevents a resumed cog1->cog2 sequence from recording cog1 twice
    # when an earlier stage is re-finalized.
    _tip_stages = [str(_e.get("stage")) for _e in chain]
    if chain:
        _seen_tip = set(_tip_stages)
        executed = [s for s in executed if s not in _seen_tip or _tip_stages[-1] == s]
    elif _mid_run_start:
        # No prior receipt on a resumed invocation: honestly start the
        # chain at this invocation entry stage, not at cog1 history.
        _from = _STAGE_ORDER.index(_entry)
        executed = [s for s in executed if _STAGE_ORDER.index(s) >= _from]
    for stage in executed:
        status = _recorded_status(str((stages_m.get(stage) or {}).get("status")))
        digests = stage_artifact_digests(manifest, stage)
        # identical recorded entry for this stage at the tip lineage?
        match = None
        for _e in chain:
            if _e.get("stage") == stage and (_e.get("artifact_digests") or {}) == digests and _e.get("status") == status:
                match = _e
        if match is not None and chain and chain[-1].get("stage") == stage and (chain[-1].get("artifact_digests") or {}) == digests and chain[-1].get("status") == status:
            continue
        entry = make_entry(
            seq=len(chain), stage=stage, status=status,
            prev_hash=(chain[-1]["hash"] if chain else GENESIS_PREV_HASH),
            input_digest=input_digest_for(manifest, stage, chain),
            digests=digests,
            degraded_reasons=_degraded_reasons if stage == "cog3" else [],
            note="" if match is None else "supersedes_earlier_entry",
        )
        chain.append(entry)
    if chain and not prior:
        origin = ("mid_run:" + _entry) if _mid_run_start else ("manifest" if chain[0].get("stage") == "cog1" else "mid_run:" + str(chain[0].get("stage")))
    return {"schema": "1.0.0", "origin": origin, "entries": chain}


def verify_run_receipt(receipt: Any, out_dir: Path, manifest: dict[str, Any] | None = None, *, check_files: bool = True) -> dict[str, Any]:
    """Real recomputation: schema + stage_chain hashes/links/artifacts."""
    from .receipt_chain import receipt_status as _rs
    return _rs(receipt, Path(out_dir), manifest, check_files=check_files)


def receipt_status(receipt: Any, out_dir: Path, manifest: dict[str, Any] | None = None, *, check_files: bool = True) -> dict[str, Any]:
    from .receipt_chain import receipt_status as _rs
    return _rs(receipt, Path(out_dir), manifest, check_files=check_files)


def load_receipt_status(out_dir: Path, manifest: dict[str, Any] | None = None, *, check_files: bool = True) -> dict[str, Any]:
    """S7: truthful status for an on-disk receipt, read fresh from disk.

    Returns {present, verified, status, broken_at, chain_entries, reason}
    with status in valid|valid_partial|broken|missing|not_checked|unknown.
    A corrupt/unparseable file (or a mid-chain append failure recorded by
    the pipeline) is {present: True, verified: False, status: broken} —
    never verified, never a pass inferred from presence. `unknown` is
    reserved for historical records with no receipt fields at all and is
    produced by callers (dashboard trove), not here: this helper always
    knows whether the file exists.
    """
    from .receipt_chain import receipt_status as _rs
    receipt_path = Path(out_dir) / "run_receipt.json"
    if not receipt_path.is_file():
        return {"present": False, "verified": False, "status": "missing",
                "broken_at": None, "chain_entries": 0, "reason": "run_receipt.json absent"}
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"present": True, "verified": False, "status": "broken",
                "broken_at": None, "chain_entries": 0,
                "reason": "run_receipt.json unparseable: " + str(exc)}
    if manifest is not None and isinstance(receipt, dict):
        rid = str(receipt.get("run_id") or "")
        if rid and str(manifest.get("run_id") or "") and rid != str(manifest.get("run_id")):
            return {"present": True, "verified": False, "status": "broken",
                    "broken_at": None, "chain_entries": 0,
                    "reason": "run_receipt run_id does not match run manifest"}
    status = _rs(receipt, Path(out_dir), manifest, check_files=check_files)
    if isinstance(manifest, dict):
        append_error = ((manifest.get("coverage") or {}).get("run_receipt_append") or {})
        if append_error.get("failed"):
            status = dict(status)
            status.update({"verified": False, "status": "broken",
                           "reason": "receipt append failed in-band: " + str(append_error.get("error") or "")})
    return status


def build_not_applicable_receipt(
    *,
    run_id: str,
    slug: str,
    version: str,
    out_dir: Path,
    policy_dir: Path,
    launcher: str = "cog7_batch",
    status: str = "completed",
    started_at: str = "",
    finished_at: str = "",
    warnings: list[str] | None = None,
    exported_count: int = 0,
    exported_labels: list[str] | None = None,
    source_sha256: str = "",
    workspace_sha256: str = "",
) -> dict[str, Any]:
    """Canonical receipt for a launcher whose scope is outside Cog1-Cog6
    (cog7 batch). All pipeline stages are not_applicable; the exported
    findings are the joined/scanned candidates that launcher produced."""
    if status not in ("completed", "incomplete", "failed"):
        status = "incomplete"
    manifest_version, hashes = policy_file_hashes(policy_dir)
    receipt: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "run_id": str(run_id),
        "launcher": str(launcher),
        "target": {
            "slug": str(slug or ""),
            "version": str(version or ""),
            "source_sha256": str(source_sha256 or ""),
            "workspace_sha256": str(workspace_sha256 or ""),
        },
        "started_at": str(started_at or finished_at or ""),
        "finished_at": str(finished_at or started_at or ""),
        "status": status,
        "stop_after": None,
        "offline": True,
        "policy": {"manifest_version": manifest_version, "policy_version": None, "file_hashes": hashes},
        "parser": {"mode": "not_run", "status": "not_applicable", "engine": None, "parser_version": None, "bridge_status": None},
        "degraded": False,
        "degraded_reasons": [],
        "stages": {s: "not_applicable" for s in _STAGE_ORDER},
        "candidate_counts": {s: None for s in _STAGE_ORDER},
        "cog4": {"gate_decisions": {}, "ledger_reason_codes": {}, "chain": {}},
        "cog5": {"triage_mode": None, "decisions": {}},
        "cog6": {
            "dedupe_groups": {},
            "selected_survivors": [],
            "exported_findings": {"count": int(exported_count or 0), "packets_written_count": 0, "packets_written": [], "labels": [str(x) for x in (exported_labels or [])]},
        },
        "warnings": [str(w) for w in (warnings or [])],
        "partial_failures": [],
        "unresolved": [],
        "receipt_chain": {},
        "stage_chain": {"schema": "1.0.0", "origin": "not_applicable_launcher", "entries": []},
    }
    validate_receipt(receipt)
    return receipt
