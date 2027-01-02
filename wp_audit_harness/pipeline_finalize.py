"""Finalization helpers for the wp_audit_harness pipeline (S5).

Verbatim extraction from pipeline.py: stage-duration stamping,
run-manifest/receipt/dashboard finalization (_finalize_summary,
_emit_single_stage_receipt), single-stage operation payloads, the
pipeline config hash fingerprint, failed-stage marking, and legacy
registry publication. pipeline.py re-exports these names so public
imports are unchanged. No behaviour change.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from .pipeline_config import PipelineConfig, PipelineSummary
from .stage_api import RunContractError, RunEvidence, hash_path
from .storage_ports import StorageContext

_log = logging.getLogger(__name__)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + chr(10),
        encoding="utf-8",
    )


def _pipeline_config_hash(config: PipelineConfig) -> str:

    excluded = {
        "out_dir", "plugin_zip", "plugin_dir", "registry_url", "skip_if_seen",
        "skip_parked", "run_id", "wpharness_home", "triage_adapter", "launcher", "entry_stage",
    }
    config_values: dict[str, Any] = {}
    for name, value in vars(config).items():
        if name in excluded:
            continue
        if isinstance(value, Path):
            config_values[name] = hash_path(value)[0] if value.exists() else str(value)
        else:
            config_values[name] = value
    adapter = config.triage_adapter
    if adapter is not None:
        config_values["triage_adapter_type"] = f"{type(adapter).__module__}.{type(adapter).__qualname__}"
    config_values["feature_flags"] = {
        key: os.environ.get(key, "").strip().lower() in {"1", "true", "yes", "on"}
        for key in (
            "WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE",
            "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
            "WP_AUDIT_GUARD_DOMINANCE_PROVER",
            "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
            "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
            "WP_AUDIT_NONCE_EXPOSURE_GRAPH",
            "WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL",
            "WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN",
            "WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL",
            "WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER",
            "WP_AUDIT_SECOND_ORDER_STATE_FLOW",
            "WP_AUDIT_TYPE_JUGGLING_ORACLE",
            "WP_AUDIT_CLOSURE_COMPLETENESS_SOLVER",
            "WP_AUDIT_CHAIN_SYNTHESIZER",
            "WP_AUDIT_SIBLING_ASYMMETRY",
            "WP_AUDIT_PATCH_VARIANT_MINER",
            "WP_AUDIT_SCANNER_BRIDGE",
            "WP_AUDIT_ECHOSPIDER",
        )
    }
    root = _repo_root()
    code_files = (
        "wp_audit_harness/pipeline.py",
        "wp_audit_harness/evidence_wiring.py",
        "cog3_graph/db.py",
        "cog3_graph/indexer.py",
        "cog3_graph/cpg_analyzer.py",
        "cog4_gates/pipeline.py",
        "cog4_gates/gates.py",
        "cog4_gates/engines/builtin_scanner.py",
        "cog4_gates/engines/cpg_scanner.py",
        "cog5_agent/loop.py",
        "cog5_agent/llm.py",
        "cog6_export/__main__.py",
    )
    config_values["_code_fingerprints"] = {
        rel: (hash_path(root / rel)[0] if (root / rel).exists() else "")
        for rel in code_files
    }
    encoded = json.dumps(config_values, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _mark_running_stage_failed(
    config: PipelineConfig, storage: StorageContext, error: BaseException
) -> None:
    manifest_path = config.out_dir / "run_manifest.json"
    if not manifest_path.is_file():
        return
    try:
        state = RunEvidence.load(config.out_dir, verify_hashes=False)
        active = next(
            (name for name, record in state.manifest["stages"].items() if record["status"] == "running"),
            None,
        )
        if active is not None:
            state.stage_event_callback = storage.record_stage
            state.finish_stage(active, status="failed", warnings=[str(error)[:500]])
    except Exception:
        _log.exception("Failed to persist terminal status for an interrupted local stage")


def _legacy_registry(config: PipelineConfig, storage: StorageContext):
    if not config.registry_url:
        return None
    raw_url = config.registry_url
    if not raw_url.startswith(("postgres://", "postgresql://")):
        for prefix in ("sqlite:///", "sqlite://"):
            if raw_url.startswith(prefix):
                raw_url = raw_url[len(prefix):]
                break
        if Path(raw_url).expanduser().resolve() == storage.control.path:
            return None
    from .registry import RegistryStore

    return RegistryStore(config.registry_url)


def _record_registry_version(
    config: PipelineConfig,
    storage: StorageContext,
    *,
    slug: str,
    version: str,
    status: str,
    artifact_sha256: str | None,
    active_installs: Any,
    last_updated: Any,
    wp_org_listed: Any,
    open_count: int,
    survivor_count: int,
    files: list[dict[str, Any]],
) -> None:
    from .registry import RegistryStore

    values = {
        "slug": slug,
        "version": version,
        "status": status,
        "zip_sha256": artifact_sha256,
        "active_installs": active_installs,
        "last_updated": last_updated,
        "wp_org_listed": wp_org_listed,
        "open_count": open_count,
        "survivor_count": survivor_count,
        "files": files,
    }
    with RegistryStore.from_control_db(storage.control) as canonical:
        canonical.record_version(**values)
    legacy = _legacy_registry(config, storage)
    if legacy is not None:
        with legacy:
            legacy.record_version(**values)


def _finalize_registry_for_summary(
    config: PipelineConfig,
    storage: StorageContext,
    summary: PipelineSummary,
    run_status: str,
) -> None:
    if not storage.artifact_sha256 or summary.stages.get("registry", {}).get("status") == "SKIPPED_ALREADY_AUDITED":
        return
    manifest_path = Path(summary.artifacts.get("workspace_manifest", ""))
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            _log.warning("Could not load Cog 1 manifest for registry publication: %s", manifest_path)
    decision = str(summary.counts.get("eligibility_verdict", ""))
    # REVIEW (routing evidence unknown) must stay re-checkable: INCOMPLETE
    # is not in should_skip's (COMPLETED, PARKED), PARKED is known-out-of-scope.
    status = (
        "PARKED" if decision == "PARK"
        else "INCOMPLETE" if decision == "REVIEW"
        else "COMPLETED" if run_status == "completed"
        else "INCOMPLETE"
    )
    _record_registry_version(
        config,
        storage,
        slug=summary.plugin_slug,
        version=summary.plugin_version,
        status=status,
        artifact_sha256=storage.artifact_sha256,
        active_installs=manifest.get("active_installs") or manifest.get("active_installs_live"),
        last_updated=manifest.get("last_updated"),
        wp_org_listed=manifest.get("wp_org_listed"),
        open_count=int(summary.counts.get("open_paths_after_cog4", 0) or 0),
        survivor_count=int(summary.counts.get("survivor_verdicts", 0) or 0),
        files=manifest.get("included_php_files", []),
    )


def _stamp_stage_durations(summary) -> None:
    """Attach duration_seconds per stage from _stage_starts/_stage_ends if present."""
    starts = getattr(summary, "_stage_starts", None) or {}
    ends = getattr(summary, "_stage_ends", None) or {}
    if not starts:
        return
    for name, t0 in starts.items():
        stage = summary.stages.get(name)
        if isinstance(stage, dict) and "duration_seconds" not in stage:
            stage["duration_seconds"] = round(float(ends.get(name, t0) - t0), 3)
    total_end = max(ends.values()) if ends else None
    if total_end is not None and starts:
        total_start = min(starts.values())
        try:
            summary.artifacts["wall_seconds"] = round(float(total_end - total_start), 3)
        except Exception:
            pass


def config_launcher(summary: PipelineSummary) -> str:
    return str(getattr(summary, "launcher", "") or "pipeline")


def _finalize_summary(summary: PipelineSummary, out_dir: Path) -> None:
    _stamp_stage_durations(summary)
    manifest_path = out_dir / "run_manifest.json"
    if manifest_path.is_file():
        run_state = RunEvidence.load(out_dir, verify_hashes=False)
        # S2: single-stage resume (entry_stage == stop_after, cog1 excluded)
        # must leave later stages pending so a subsequent execute_cog_stage
        # can run them; only terminal (stop_after=cog6) or fresh runs skip.
        _single_stage_resume = (
            getattr(summary, "entry_stage", "cog1") == summary.stop_after
            and summary.stop_after != "cog6"
        )
        if not _single_stage_resume:
            run_state.skip_pending_stages(
                f"Pipeline ended at or before {summary.stop_after}; no later stage was executed."
            )
        stage_statuses = [record["status"] for record in run_state.manifest["stages"].values()]
        if "failed" in stage_statuses:
            final_status = "failed"
        elif all(status == "succeeded" for status in stage_statuses):
            final_status = "completed"
        else:
            final_status = "incomplete"
        run_state.set_status(final_status)
        summary.run_id = run_state.run_id
        summary.run_manifest_path = str(manifest_path)
        summary.artifacts["run_manifest"] = str(manifest_path)

    summary_path = out_dir / "pipeline_summary.json"
    summary.artifacts["pipeline_summary"] = str(summary_path)
    _write_json(summary_path, summary.to_dict())

    # Milestone 2: unified run receipt, fail-closed. A run that cannot
    # produce a schema-valid receipt is marked incomplete in the manifest
    # (and a receipt_error recorded on the summary) instead of being left
    # looking complete. Re-finalize once after stamping the artifact so
    # pipeline_summary.json itself carries the run_receipt reference.
    if manifest_path.is_file():
        from .run_receipt import ReceiptValidationError, write_run_receipt
        # S7: a pre-existing receipt for a DIFFERENT run must never be
        # extended — reject before any append happens (fail-closed).
        _existing_receipt = out_dir / "run_receipt.json"
        if _existing_receipt.is_file():
            try:
                _edoc = json.loads(_existing_receipt.read_text(encoding="utf-8"))
                if isinstance(_edoc, dict) and str(_edoc.get("run_id") or "") not in ("", str(run_state.run_id)):
                    _err = "run_receipt.json run_id does not match the run manifest; refusing to extend a foreign receipt."
                    run_state.update_metadata(coverage={"run_receipt_append": {"failed": True, "error": _err}})
                    if run_state.manifest.get("status") != "failed":
                        run_state.set_status("incomplete")
                    summary.counts["receipt_error"] = _err
                    summary.artifacts.pop("run_receipt", None)
                    _write_json(summary_path, summary.to_dict())
                    raise ReceiptValidationError(_err)
            except ReceiptValidationError:
                raise
            except Exception:
                # Corrupt existing receipt: append cannot be trusted.
                # Surface in-band (manifest coverage + counts) and fail closed.
                _err = "existing run_receipt.json is corrupt/unparseable; refusing to append."
                try:
                    run_state.update_metadata(coverage={"run_receipt_append": {"failed": True, "error": _err}})
                except Exception:
                    pass
                if run_state.manifest.get("status") != "failed":
                    run_state.set_status("incomplete")
                summary.counts["receipt_error"] = _err
                summary.artifacts.pop("run_receipt", None)
                _write_json(summary_path, summary.to_dict())
                raise ReceiptValidationError(_err)
        try:
            effective = out_dir / "cog2" / "effective_policies"
            policy_dir = effective if (effective / "manifest.json").is_file() else _repo_root() / "policies"
            receipt_path = write_run_receipt(
                summary.to_dict(), run_state.manifest, out_dir, policy_dir,
                launcher=str((run_state.manifest.get("execution") or {}).get("launcher") or config_launcher(summary)),
            )
            summary.artifacts["run_receipt"] = str(receipt_path)
            summary.counts.pop("receipt_error", None)
            _write_json(summary_path, summary.to_dict())
        except ReceiptValidationError as exc:
            # S7: surface the append/build failure in-band in the manifest
            # (coverage.run_receipt_append) so stage payloads report it
            # truthfully instead of a stale "present" claim.
            try:
                run_state.update_metadata(coverage={"run_receipt_append": {"failed": True, "error": str(exc)}})
            except Exception:
                pass
            if run_state.manifest.get("status") != "failed":
                run_state.set_status("incomplete")
            summary.counts["receipt_error"] = str(exc)
            summary.artifacts.pop("run_receipt", None)
            _write_json(summary_path, summary.to_dict())
            raise

    # Quick-wins S8.7: wire dashboard_export into finalize (best-effort;
    # never breaks the pipeline) and print a review-reason histogram.
    try:

        from .dashboard_export import export_dashboard as _export_dashboard

        _dash_path = out_dir / "dashboard.json"
        _dash = _export_dashboard(
            _dash_path,
            batch_state=out_dir / "batch_state.json",
            batch_summary=out_dir / "batch_summary.json",
        )
        summary.artifacts["dashboard"] = str(_dash_path)
    except Exception:  # noqa: BLE001 - dashboard is additive only
        _log.debug("dashboard_export skipped", exc_info=True)
    try:
        from collections import Counter as _Counter2

        _rq = out_dir / "cog5" / "review_queue.jsonl"
        if _rq.is_file():
            _reasons: list[str] = []
            for _line in _rq.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not _line.strip():
                    continue
                try:
                    _rec = json.loads(_line)
                except Exception:
                    continue
                for _r in _rec.get("reasons") or []:
                    _reasons.append(str(_r).split(":")[0])
                _reasons.append(str(_rec.get("disposition") or "unknown"))
            summary.counts["review_reason_histogram"] = dict(sorted(_Counter2(_reasons).items()))
            if _reasons:
                _log.info("review-reason histogram: %s", summary.counts["review_reason_histogram"])
    except Exception:  # noqa: BLE001
        _log.debug("review-reason histogram skipped", exc_info=True)
    _write_json(summary_path, summary.to_dict())

# --- Single-stage execution (moved from stage_api; pipeline is the sole Cog wiring) ---

def _read_manifest_artifact(state: RunEvidence, name: str) -> dict[str, Any]:
    reference = state.manifest["artifacts"].get(name)
    if not isinstance(reference, dict):
        raise RunContractError(f"Required artifact {name!r} is not registered for this run.")
    path = state.resolve_artifact(str(reference["path"]))
    actual_hash, actual_size = hash_path(path)
    if actual_hash != reference["sha256"] or actual_size != reference["size_bytes"]:
        raise RunContractError(f"Required artifact {name!r} hash or size no longer matches the manifest.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RunContractError(f"Required artifact {name!r} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise RunContractError(f"Required artifact {name!r} must contain a JSON object.")
    return payload


def _run_state_for_operation(run_dir: Path, arguments: dict[str, Any]) -> RunEvidence:
    state = RunEvidence.load(run_dir)
    supplied_id = arguments.get("run_id")
    if not isinstance(supplied_id, str) or supplied_id != state.run_id:
        raise RunContractError("run_id does not match the run manifest at run_dir.")
    if arguments.get("offline", True) is not True:
        raise RunContractError("Stage operations are offline-only; set offline=true or omit it.")
    return state


def _operation_payload(
    state: RunEvidence,
    stage: str,
    summary: dict[str, Any],
    *,
    evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    record = state.manifest["stages"][stage]
    artifact_names = record.get("artifacts", [])
    return {
        "schema_version": state.manifest["schema_version"],
        "run_id": state.run_id,
        "stage": stage,
        "status": record["status"],
        "coverage": record.get("coverage", {}),
        "summary": summary,
        "evidence": (evidence or [])[:50],
        "artifacts": {
            name: state.manifest["artifacts"][name]
            for name in artifact_names
            if name in state.manifest["artifacts"]
        },
        "warnings": list(record.get("warnings", [])),
        "receipt_chain": state.manifest.get("receipt_chain", {}),
        "run_receipt": _receipt_status_for(state),
    }


def _receipt_status_for(state: RunEvidence) -> dict[str, Any]:
    """S7: truthful run_receipt status for stage payloads, read fresh.

    Shape: {present, verified, status, broken_at, chain_entries, ...}.
    A corrupt existing receipt or a failed append (recorded by
    _finalize_summary in manifest coverage) reads broken, never verified.
    """
    try:
        from .run_receipt import load_receipt_status
        return load_receipt_status(state.root, state.manifest)
    except Exception as exc:  # noqa: BLE001 - status must never crash a payload
        return {"present": (state.root / "run_receipt.json").is_file(),
                "verified": False, "status": "broken", "broken_at": None,
                "chain_entries": 0, "reason": "receipt status check failed: " + str(exc)}


def _emit_single_stage_receipt(state: RunEvidence, run_dir: Path) -> Path:
    """Milestone 3: after cog6, emit the canonical receipt for a single-stage run.

    Mirrors _finalize_summary semantics: pending stages are skipped, final
    status derived from stage outcomes, receipt built from manifest
    coverage/artifacts (no PipelineSummary exists on this path). Fail-closed:
    ReceiptValidationError marks the run incomplete and propagates.
    """
    from .run_receipt import ReceiptValidationError, write_run_receipt
    state.skip_pending_stages("Single-stage run ended at cog6; no later stage was executed.")
    statuses = [r["status"] for r in state.manifest["stages"].values()]
    if "failed" in statuses:
        final = "failed"
    elif all(s in ("succeeded", "incomplete") for s in statuses):
        final = "incomplete" if "incomplete" in statuses else "completed"
    else:
        final = "incomplete"
    state.set_status(final)
    try:
        receipt_path = write_run_receipt(
            {}, state.manifest, run_dir, _repo_root() / "policies",
            launcher=str((state.manifest.get("execution") or {}).get("launcher") or "stage_api"),
        )
    except ReceiptValidationError as exc:
        try:
            state.update_metadata(coverage={"run_receipt_append": {"failed": True, "error": str(exc)}})
        except Exception:
            pass
        if state.manifest.get("status") != "failed":
            state.set_status("incomplete")
        (run_dir / "pipeline_summary.json").write_text(
            json.dumps({"schema_version": "1.0.0", "run_id": state.run_id, "status": "incomplete",
                        "counts": {"receipt_error": str(exc)}, "artifacts": {}}, indent=2, sort_keys=True) + chr(10),
            encoding="utf-8",
        )
        raise
    return receipt_path
