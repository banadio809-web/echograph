"""Top-level orchestrator chaining Cogs 1 through 6 with schema handoff adapters.

Strictly defensive source-code auditing harness:
- Intake & noise filtering (Cog 1)
- Stage 0 policy eligibility & scope routing (Cog 2)
- SQLite code graph & AST surface indexing (Cog 3)
- Deterministic static analysis & receipt-backed kill gates (Cog 4)
- Constrained 4-primitive disproof-first triage loop (Cog 5)
- Pre-filing deduplication, SARIF/JSONL remediation & packet drafts (Cog 6)

Zero exploit generation, zero PoC payloads, zero live-site probing, zero auto-submission.
"""

from __future__ import annotations

import hashlib
import time
import json
import logging
import re
import shutil
import sqlite3
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from types import SimpleNamespace as _SimpleNamespace

from cog1_intake.pipeline import IntakeRequest, run_intake
from cog2_eligibility.evaluator import evaluate_plugin
from cog2_eligibility.policy_loader import load_policy_bundle, parse_iso_date
from cog3_graph.indexer import Cog3Indexer
from cog4_gates.ledger import RECEIPT_SCHEMA_VERSION as COG4_RECEIPT_SCHEMA_VERSION
from cog4_gates.ledger import verify_chain as verify_cog4_chain
from cog4_gates.pipeline import run_cog4_pipeline
from cog5_agent.contracts import (
    DEFAULT_PLUGIN_TOKEN_BUDGET,
    MAX_CONTEXT_LINES,
    MAX_PLUGIN_TOKEN_BUDGET,
    TokenBudgetTracker,
)
from cog5_agent.db import connect_db, init_db as init_cog5_db, verify_receipt_chain as verify_cog5_chain
from cog6_export.dedupe import DedupeChecker
from cog5_agent.pattern_adapter import DeterministicMockAdapter
from cog5_agent.real_adapter import RealTriageAdapter, normalize_vuln_class
from cog5_agent.loop import Cog5Loop, write_survivors
from cog5_agent.primitives import Cog5Primitives
from cog6_export.__main__ import run_pipeline as run_cog6_pipeline
from .stage_api import RunEvidence, RunContractError, _bounded_integer_argument, execute_stage_operation, hash_path
from .storage_ports import StorageContext, resolve_wpharness_home
from .storage_adr import uuidv7_str
from .observability import tracer_from_env
from .pipeline_config import (
    MOCK_TRIAGE_WARNING,
    TRIAGE_MODES,
    TRIAGE_MODES_SORTED,
    PipelineConfig,
    PipelineSummary,
    _apply_wordfence_decjan_override,
    _log,
    _repo_root,
    _utc_now_iso,
    validate_triage_mode,
    warn_if_mock_triage,
)
from .pipeline_adapters import (
    STAGES,
    STAGE_ORDER,
    _COG4_CLASS_TO_COG5_CLASS,
    _SCANNER_CATEGORY_TO_COG4,
    _VULN_TO_CWE,
    _canonical_fingerprint,
    _scanner_category_to_cog4,
    bridge_scanner_candidates_to_cog5_db,
    _VULN_TO_MISSING_CONTROL,
    _echograph_installs,
    _prepare_policy_dir,
    _should_run,
    _skip_before,
    adapt_eligibility_for_cog6,
    adapt_manifest_for_cog6,
    adapt_survivors_for_cog6,
    echospider_gate,
    _dedupe_dupe_candidate_ids,
    bridge_cog4_open_paths_to_cog5_db,
)
from .pipeline_cog7_hooks import (
    _apply_cog7_dynamic_feedback,
    _handlers_label,
    _record_stage_spans,
    _run_echospider,
    _run_scanner_bridge,
    engine_binary_status,
    missing_requested_engines,
    split_mock_survivors,
    stamp_survivor_provenance,
)
from .pipeline_orchestrator import _run_pipeline
from .pipeline_finalize import (
    _emit_single_stage_receipt,
    _finalize_registry_for_summary,
    _finalize_summary,
    _legacy_registry,
    _mark_running_stage_failed,
    _operation_payload,
    _pipeline_config_hash,
    _read_manifest_artifact,
    _record_registry_version,
    _run_state_for_operation,
    _stamp_stage_durations,
    config_launcher,
)

STAGES = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
STAGE_ORDER = STAGES



















def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")






def run_pipeline(config: PipelineConfig) -> PipelineSummary:
    """Execute an audit with one canonical storage context for its full lifecycle."""
    if getattr(config, "env_flags", ()):
        from .scan_modes import apply_env_flags as _apply_env_flags
        _apply_env_flags(config.env_flags)
    home = resolve_wpharness_home(config.wpharness_home)
    effective_config = replace(config, wpharness_home=home)
    storage = StorageContext.open(home)
    try:
        summary = _run_pipeline(effective_config, storage)
        manifest_path = Path(summary.run_manifest_path)
        run_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        status = str(run_manifest.get("status", "incomplete"))
        graph_receipt = storage.finalize_graph(status)
        _graph_finalized = graph_receipt is not None
        if graph_receipt is not None and storage.graph_shard is not None:
            # S2: on resumed runs the compatibility export for already-run
            # stages must not overwrite the manifest-hashed graph artifact.
            if effective_config.entry_stage == "cog1":
                compatibility_graph = storage.graph_shard.export_to(
                    effective_config.out_dir / "cog3" / "code_graph.db"
                )
            else:
                compatibility_graph = effective_config.out_dir / "cog3" / "code_graph.db"
            summary.artifacts.update(
                {
                    "code_graph_db": str(compatibility_graph),
                    "canonical_graph_shard": str(graph_receipt["clean_path"]),
                    "graph_shard_blob_sha256": str(graph_receipt["stored_sha256"]),
                    "graph_shard_sha256": str(graph_receipt["uncompressed_sha256"]),
                }
            )
        _finalize_registry_for_summary(effective_config, storage, summary, status)
        storage.finish_run(status)
        summary.artifacts.update(
            {
                "adr_control_db": str(storage.layout.control_db),
                "adr_run_id": uuidv7_str(storage.run_id) if storage.run_id else "",
                "adr_job_id": uuidv7_str(storage.job_id) if storage.job_id else "",
                "artifact_id": storage.artifact_id.hex() if storage.artifact_id else "",
                "artifact_sha256": storage.artifact_sha256 or "",
                "artifact_size_bytes": str(storage.artifact_size_bytes or 0),
                "source_blob_sha256": storage.source_blob_sha256 or "",
            }
        )
        _write_json(effective_config.out_dir / "pipeline_summary.json", summary.to_dict())
        _record_stage_spans(effective_config, run_manifest, summary)
        return summary
    except Exception as exc:
        _mark_running_stage_failed(effective_config, storage, exc)
        try:
            storage.fail_run(exc)
        except Exception:
            _log.exception("Failed to persist canonical audit failure state")
        raise
    finally:
        storage.close()


























