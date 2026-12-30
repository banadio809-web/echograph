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

STAGES = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")
STAGE_ORDER = STAGES


_VULN_TO_CWE = {
    "SQLI": "CWE-89",
    "SQL_INJECTION": "CWE-89",
    "XSS": "CWE-79",
    "REFLECTED_XSS": "CWE-79",
    "STORED_XSS": "CWE-79",
    "LFI": "CWE-22",
    "LOCAL_FILE_INCLUSION": "CWE-22",
    "PATH_TRAVERSAL": "CWE-22",
    "RFI": "CWE-98",
    "OBJECT_INJECTION": "CWE-502",
    "OBJ_INJ": "CWE-502",
    "DESERIALIZATION": "CWE-502",
    "UNSERIALIZE": "CWE-502",
    "SSRF": "CWE-918",
    "ARBITRARY_FILE_UPLOAD": "CWE-434",
    "FILE_UPLOAD": "CWE-434",
    "ARBITRARY_FILE_READ": "CWE-22",
    "FILE_READ": "CWE-22",
    "ARBITRARY_FILE_DELETE": "CWE-22",
    "ARBITRARY_FILE_DELETION": "CWE-22",
    "FILE_DELETE": "CWE-22",
    "ARBITRARY_OPTIONS_UPDATE": "CWE-862",
    "OPTIONS_UPDATE": "CWE-862",
    "MISSING_AUTH": "CWE-862",
    "AUTHZ": "CWE-862",
    "AUTH_SESSION": "CWE-287",
    "IDOR": "CWE-639",
    "PRIV_ESC": "CWE-269",
    "PRIVILEGE_ESCALATION": "CWE-269",
    "CSRF": "CWE-352",
    "RCE": "CWE-94",
    "EXEC": "CWE-78",
    "COMMAND_INJECTION": "CWE-78",
    "CMDI": "CWE-78",
    "INFO_DISCLOSURE": "CWE-200",
}

_VULN_TO_MISSING_CONTROL = {
    "SQLI": "missing_wpdb_prepare",
    "SQL_INJECTION": "missing_wpdb_prepare",
    "XSS": "missing_output_escaping",
    "REFLECTED_XSS": "missing_output_escaping",
    "STORED_XSS": "missing_output_escaping",
    "LFI": "missing_path_validation",
    "LOCAL_FILE_INCLUSION": "missing_path_validation",
    "PATH_TRAVERSAL": "missing_path_validation",
    "OBJECT_INJECTION": "missing_allowed_classes_false",
    "OBJ_INJ": "missing_allowed_classes_false",
    "DESERIALIZATION": "missing_allowed_classes_false",
    "UNSERIALIZE": "missing_allowed_classes_false",
    "MISSING_AUTH": "missing_capability_check",
    "AUTHZ": "missing_capability_check",
    "AUTH_SESSION": "missing_authentication_check",
    "ARBITRARY_OPTIONS_UPDATE": "missing_capability_check",
    "OPTIONS_UPDATE": "missing_capability_check",
    "CSRF": "missing_nonce_check",
    "PRIV_ESC": "missing_capability_check",
    "PRIVILEGE_ESCALATION": "missing_capability_check",
}

_COG4_CLASS_TO_COG5_CLASS = {
    "sql_injection": "SQLI",
    "sqli": "SQLI",
    "xss": "XSS",
    "reflected_xss": "XSS",
    "stored_xss": "XSS",
    "dom_xss": "XSS",
    "lfi": "LFI",
    "local_file_inclusion": "LFI",
    "path_traversal": "LFI",
    "object_injection": "OBJECT_INJECTION",
    "php_object_injection": "OBJECT_INJECTION",
    "deserialization": "OBJECT_INJECTION",
    "unserialize": "OBJECT_INJECTION",
    "arbitrary_options_update": "ARBITRARY_OPTIONS_UPDATE",
    "options_update": "ARBITRARY_OPTIONS_UPDATE",
    "ssrf": "SSRF",
    "arbitrary_file_upload": "FILE_UPLOAD",
    "arbitrary_file_read": "FILE_READ",
    "arbitrary_file_delete": "FILE_DELETE",
    "arbitrary_file_deletion": "FILE_DELETE",
    "rce": "RCE",
    "exec": "RCE",
    "command_injection": "CMDI",
    "csrf": "CSRF",
    "missing_auth": "MISSING_AUTH",
    "broken_access_control": "MISSING_AUTH",
    "auth_bypass_admin": "AUTH_SESSION",
    "auth_session_switch": "AUTH_SESSION",
    "privilege_escalation": "PRIV_ESC",
    "priv_esc": "PRIV_ESC",
    "info_disclosure": "INFO_DISCLOSURE",
}

_log = logging.getLogger(__name__)


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _apply_wordfence_decjan_override(bundle, enabled: bool):
    """Use the slow-down policy consistently when the explicit mode flag is set."""
    if enabled and bundle.wordfence_window_name != "wordfence-slowdown":
        return replace(
            bundle,
            wordfence_active=bundle.wordfence_slowdown,
            wordfence_window_name="wordfence-slowdown",
        )
    return bundle


@dataclass(frozen=True)
class PipelineConfig:
    """Configuration for an end-to-end defensive audit harness run."""

    out_dir: Path
    plugin_zip: Path | None = None
    plugin_dir: Path | None = None
    slug: str | None = None
    expected_version: str | None = None
    offline: bool = True
    triage_mode: str = "real"  # default: reachability-backed; mock is loud pattern-only
    prefer_php_bridge: bool = True
    # Section 9 item 3: parser consolidation controls.
    # require_php_bridge=True fails closed: Cog 3 raises instead of falling
    # back when the canonical PHP bridge cannot parse a file.
    require_php_bridge: bool = False
    allow_python_fallback: bool = True
    allow_tree_sitter_fallback: bool = False
    mvdp_index: Path | None = None
    own_bounty: bool = False
    program_policy: Path | None = None
    stop_after: str = "cog6"
    # S2: resume at an existing run (single-stage entry). "cog1" = fresh
    # intake; later values load run_dir state instead of re-running Cog 1.
    entry_stage: str = "cog1"
    max_tokens: int = DEFAULT_PLUGIN_TOKEN_BUDGET
    context_lines: int = 12
    as_of: str | None = None
    run_psalm: bool = False
    run_opengrep: bool = False
    run_phpstan: bool = False
    run_php_worker: bool = False
    run_echograph: bool = False
    # Item 5: Echograph lab differential runs only when BOTH are set
    # (SafetyGovernor-checked localhost); never default-live.
    echograph_lab_base_url: str | None = None
    echograph_lab_events_path: Path | None = None
    echograph_lab_ledger_path: Path | None = None
    incremental: bool = False
    # WP.org metadata injected by batch driver (installs/last_updated/
    # wp_org_listed/version/download_link); merged into manifest pre-Cog2
    # so offline zip runs do not PARK non-mVDP plugins for installs=0.
    metadata_override: dict[str, Any] | None = None
    # Real triage hook: object with propose_symbols/triage_path (Cog5
    # TriageAdapter protocol). None = deterministic mock (or the real
    # adapter when triage_mode="real").
    triage_adapter: Any | None = None
    # Dedupe cache files ({fetched_at, entries}); absent/stale cache =
    # dedupe UNKNOWN, no survivors in real mode, no packets (fail-closed).
    wordfence_cache: Path | None = None
    osv_cache: Path | None = None
    github_cache: Path | None = None
    scaffold_lab_packs: bool = False
    # Optional persistent SQLite/PostgreSQL registry URL for repeat-skip & version diffing.
    registry_url: str | None = None
    skip_if_seen: bool = False
    skip_parked: bool = False
    # Dec 15 - Jan 15 Wordfence Standard high-threat window: only six
    # accepted classes (RCE, arb file upload/read/deletion, auth bypass,
    # priv esc), unauth/Subscriber/Customer, 1,000+ active installs.
    # Everything else is auto-killed by Cog 4 G0 (fail-closed).
    wordfence_decjan_mode: bool = False
    run_id: str | None = None
    opengrep_full_sweep: bool = False
    # ADR-0001 storage root. None resolves through WPHARNESS_HOME or the default.
    wpharness_home: Path | None = None
    # Scan mode preset (full/quick/decjan/rest-api/ajax/shortcode/file-ops/database/auth/xss/deserialization).
    # When set, individual engine/class/hook flags below are derived from the preset.
    scan_mode: str | None = None
    # Explicit override of eligible vulnerability classes (class_ids, e.g. "sqli","xss","rce").
    eligible_classes: tuple[str, ...] | None = None
    # Explicit override of Cog 3 hook types to trace (e.g. "rest","ajax","shortcode").
    hook_types: tuple[str, ...] | None = None
    # Explicit component focus for targeted component scans.
    focus_components: tuple[str, ...] | None = None
    # Report §5.3: wall-clock budget for Cog 3 graph construction (None = unbounded).
    cog3_timeout_seconds: int | None = None
    # Optional fast-scanner (Go/PHP utility) bridge. Disabled by default.
    scanner_binary: Path | None = None
    scanner_manifest: Path | None = None
    scanner_findings: Path | None = None
    scanner_lab_results: Path | None = None
    scanner_lab_trusted_keys: dict[str, str] | None = None
    scanner_workers: int = 4
    scanner_enable: bool = False
    # Optional EchoSpider browser exploration streamline. Disabled by default.
    echospider_enable: bool = False
    echospider_base_url: str = "http://localhost:8089"
    echospider_accounts: Path | None = None
    echospider_daemon: Path | None = None
    echospider_worker: Path | None = None
    echospider_roles: tuple[str, ...] = ("anonymous", "subscriber", "administrator")
    echospider_container: str = "eglab-wordpress-1"
    echospider_findings: Path | None = None
    echospider_path: str = "/"
    echospider_budget_ms: int = 60000
    # WP_AUDIT_* feature flags enabled for this run (via CLI --enable-env-flag
    # or a scan mode). Applied to os.environ at the start of run_pipeline so
    # library callers get the same surface as the CLI.
    env_flags: tuple[str, ...] = ()
    # Milestone 3: launcher identity stamped into manifest execution + receipt.
    launcher: str = "pipeline"

    def __post_init__(self) -> None:
        if self.entry_stage not in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6"):
            raise ValueError(f"Invalid entry_stage: {self.entry_stage!r}")
        if self.stop_after not in ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6"):
            raise ValueError(f"Invalid stop_after stage: {self.stop_after!r}")
        if ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6").index(self.entry_stage) > (
            "cog1", "cog2", "cog3", "cog4", "cog5", "cog6"
        ).index(self.stop_after):
            raise ValueError("entry_stage must be at or before stop_after")
        if (
            type(self.max_tokens) is not int
            or not 1 <= self.max_tokens <= MAX_PLUGIN_TOKEN_BUDGET
        ):
            raise ValueError(
                f"max_tokens must be an integer between 1 and {MAX_PLUGIN_TOKEN_BUDGET}"
            )
        if (
            type(self.context_lines) is not int
            or not 0 <= self.context_lines <= MAX_CONTEXT_LINES
        ):
            raise ValueError(
                f"context_lines must be an integer between 0 and {MAX_CONTEXT_LINES}"
            )


@dataclass
class PipelineSummary:
    """Structured run summary emitted as pipeline_summary.json."""

    schema_version: str = "1.0.0"
    generated_at: str = field(default_factory=_utc_now_iso)
    plugin_slug: str = ""
    plugin_version: str = ""
    offline: bool = True
    triage_mode: str = "real"
    stop_after: str = "cog6"
    auto_submitted: bool = False
    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    counts: dict[str, Any] = field(default_factory=dict)
    # Section 9 item 3: single degraded-fallback label for the whole run.
    # True whenever Cog 3 produced results without a successful canonical
    # PHP bridge parse. Mirrored into the run manifest coverage block.
    degraded: bool = False
    degraded_reasons: list[str] = field(default_factory=list)
    degraded_label: str = "canonical"
    receipt_chain: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    run_id: str = ""
    run_manifest_path: str = ""
    launcher: str = "pipeline"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _prepare_policy_dir(
    base_policy_dir: Path,
    program_policy: Path | None,
    own_bounty: bool,
    plugin_slug: str,
    target_dir: Path,
) -> Path:
    """Resolve an effective Cog 2 policy directory without mutating repository defaults."""
    if program_policy is not None and program_policy.is_dir():
        source_dir = program_policy
    else:
        source_dir = base_policy_dir

    if not own_bounty and (program_policy is None or program_policy.is_dir()):
        return source_dir

    if target_dir.exists():
        shutil.rmtree(target_dir)
    shutil.copytree(source_dir, target_dir)

    if program_policy is not None and program_policy.is_file():
        shutil.copy2(program_policy, target_dir / program_policy.name)

    if own_bounty and plugin_slug:
        own_bounty_path = target_dir / "own-bounty.json"
        if own_bounty_path.is_file():
            data = json.loads(own_bounty_path.read_text(encoding="utf-8"))
        else:
            data = {
                "registry_id": "own-bounty",
                "version": "1.0.0",
                "description": "Plugins operating their own public bug bounty program.",
                "programs": {},
            }
        programs = data.setdefault("programs", {})
        programs[plugin_slug.strip().lower()] = {
            "vendor": plugin_slug,
            "program_type": "own_public_bounty",
            "wordfence_out_of_scope": True,
            "reason": "Marked as own public bounty program via --own-bounty.",
        }
        own_bounty_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    return target_dir


def bridge_cog4_open_paths_to_cog5_db(
    *,
    cog4_db_path: Path,
    cog5_db_path: Path,
    plugin_slug: str,
    plugin_version: str,
    source_hash: str,
    cog3_db_path: Path | None = None,
) -> int:
    """Copy OPEN candidate paths from Cog 4 SQLite schema into Cog 5 SQLite schema.

    Preserves each cog's native SQLite schema and independent SHA-256 receipt hash chain.
    """
    cog5_conn = connect_db(str(cog5_db_path))
    try:
        init_cog5_db(cog5_conn)
        cog4_conn = sqlite3.connect(str(cog4_db_path))
        try:
            rows = cog4_conn.execute(
                """
                SELECT id, class_id, canonical_file, line, source_node,
                       intermediates, sink_node, hook, metadata_json
                FROM candidate_paths
                WHERE status = 'OPEN'
                ORDER BY class_id, canonical_file, line
                """
            ).fetchall()
        finally:
            cog4_conn.close()

        # Cog 3 entry points (hook type/name, permission_callback,
        # callback symbol range) so Cog 5 reachability traces the real
        # entry gate instead of an auth hint.
        cog3_entries: list[dict[str, Any]] = []
        if cog3_db_path is not None and cog3_db_path.is_file():
            try:
                c3 = sqlite3.connect(str(cog3_db_path))
                try:
                    for er in c3.execute(
                        """
                        SELECT e.hook_type, e.hook_name, e.auth_context,
                               e.permission_callback, s.fqname, s.start_line,
                               s.end_line, f.path
                        FROM entry_points e
                        LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                        LEFT JOIN files f ON f.id = s.file_id
                        """
                    ).fetchall():
                        cog3_entries.append({
                            "hook_type": er[0], "hook_name": er[1],
                            "auth_context": er[2], "permission_callback": er[3],
                            "callback": er[4], "start_line": er[5],
                            "end_line": er[6], "file": er[7],
                        })
                finally:
                    c3.close()
            except sqlite3.Error as exc:
                _log.warning("Failed reading Cog 3 entry_points from %s: %s", cog3_db_path, exc)
                cog3_entries = []

        inserted = 0
        for row in rows:
            orig_id, class_id, canonical_file, line, source_node, intermediates, sink_node, hook, metadata_json = row
            digest = hashlib.sha256(str(orig_id).encode("utf-8")).hexdigest()[:12]
            path_id = f"p_{digest}"
            line_num = max(1, int(line or 1))
            raw_class = str(class_id or "").lower()
            session_sink = bool(re.search(
                r"\b(?:wp_set_auth_cookie|wp_set_current_user|switch_to_user|wp_login)\b",
                str(sink_node or ""), re.IGNORECASE,
            ))
            vuln_class = (
                "auth_session" if session_sink else normalize_vuln_class(
                    _COG4_CLASS_TO_COG5_CLASS.get(raw_class, raw_class or "unknown"))
            )
            hook_text = str(hook or "")
            auth_context = "unauthenticated" if "nopriv" in hook_text.lower() else "subscriber"
            entry_point = str(source_node or hook_text or "entry")
            sink_symbol = str(sink_node or raw_class or "sink")
            inter_nodes = str(intermediates or "[]")
            # Preserve the hook so Cog 5 reachability can trace the real
            # entry gate (ajax nopriv/priv, REST, shortcode) instead of
            # trusting the upstream auth hint.
            annotations: dict[str, Any] = {"cog4_candidate_id": str(orig_id)}
            try:
                candidate_metadata = json.loads(metadata_json or "{}")
            except (json.JSONDecodeError, TypeError):
                candidate_metadata = {}
            graph_facts = candidate_metadata.get("graph_facts", [])
            if isinstance(graph_facts, list) and graph_facts:
                annotations["semantic_facts"] = graph_facts[:40]
            php_worker_evidence = candidate_metadata.get("php_worker_evidence", {})
            if (
                isinstance(php_worker_evidence, dict)
                and php_worker_evidence.get("authority") == "candidate_only"
                and isinstance(php_worker_evidence.get("backward_slice"), dict)
            ):
                annotations["php_worker_evidence"] = {
                    "authority": "candidate_only",
                    "worker_version": str(php_worker_evidence.get("worker_version", "unknown")),
                    "backward_slice": php_worker_evidence["backward_slice"],
                }
            # Item 5/6: carry Echograph stage stamps (hypothesis_id,
            # frontier, dynamic verdict, lab receipt) into Cog5 so the
            # real adapter can promote/demote without re-running anything.
            for _key in ("hypothesis_id", "echograph_candidate_id",
                         "echograph_scope", "echograph_frontier",
                         "echograph_dynamic_verdict", "echograph_lab_receipt",
                         "echograph_duplicate_entrypoints"):
                if _key in candidate_metadata:
                    annotations[_key] = candidate_metadata[_key]
            if hook_text:
                annotations["hook"] = hook_text
                low_hook = hook_text.lower()
                if "register_rest_route" in low_hook or "rest" in low_hook:
                    annotations["entry_kind"] = "rest"
                elif "shortcode" in low_hook:
                    annotations["entry_kind"] = "shortcode"
            # Match a Cog 3 entry whose callback contains the sink line
            # (same file) or is named by the Cog 4 source node.
            entry_file, entry_line = str(canonical_file), line_num
            for ent in cog3_entries:
                callback = str(ent.get("callback") or "")
                same_file = str(ent.get("file") or "") == str(canonical_file)
                contains = (
                    same_file and ent.get("start_line") is not None
                    and int(ent["start_line"]) <= line_num <= int(ent["end_line"] or line_num)
                )
                named = bool(callback) and callback.split("::")[-1] in entry_point
                if contains or named:
                    annotations["hook"] = str(ent.get("hook_name") or hook_text)
                    annotations["entry_kind"] = str(ent.get("hook_type") or "")
                    if ent.get("permission_callback"):
                        annotations["permission_callback"] = str(ent["permission_callback"])
                    if callback:
                        annotations["entry_callback"] = callback
                    if same_file and ent.get("start_line"):
                        entry_file = str(ent["file"])
                        entry_line = int(ent["start_line"])
                    if ent.get("hook_type") == "ajax_nopriv":
                        auth_context = "unauthenticated"
                    elif ent.get("hook_type") == "admin_post" and "nopriv" in str(ent.get("hook_name", "")).lower():
                        auth_context = "unauthenticated"
                    break
            annotations_json = json.dumps(annotations)
            insert_cursor = cog5_conn.execute(
                """
                INSERT OR IGNORE INTO candidate_paths (
                    path_id, plugin_slug, plugin_version,
                    entry_point, entry_file, entry_line,
                    intermediate_nodes,
                    sink_symbol, sink_file, sink_line,
                    vuln_class, auth_context, rank_score,
                    status, source_hash, annotations_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                """,
                (
                    path_id,
                    plugin_slug,
                    plugin_version,
                    entry_point,
                    entry_file,
                    entry_line,
                    inter_nodes,
                    sink_symbol,
                    str(canonical_file),
                    line_num,
                    vuln_class,
                    auth_context,
                    0.8 if auth_context == "unauthenticated" else 0.5,
                    source_hash,
                    annotations_json,
                ),
            )
            inserted += int(insert_cursor.rowcount == 1)

        # Seed symbols from Cog 3 code_graph.db into Cog 5 symbols table if present.
        if cog3_db_path is not None and cog3_db_path.is_file():
            try:
                c3_conn = sqlite3.connect(str(cog3_db_path))
                try:
                    sym_rows = c3_conn.execute(
                        """
                        SELECT s.id, s.fqname, s.type, s.role_tag, COALESCE(f.path, ''),
                               s.start_line, s.end_line, s.confidence
                        FROM symbols s
                        LEFT JOIN files f ON f.id = s.file_id
                        """
                    ).fetchall()
                    
                    df_rows = c3_conn.execute(
                        """
                        SELECT symbol_id, target_var, source_expr, line, is_sanitized, sanitizer_fqname
                        FROM data_flow_edges
                        """
                    ).fetchall()
                finally:
                    c3_conn.close()
                
                now_iso = _utc_now_iso()
                for sym_id, fqname, sym_type, role_tag, file_path, start_line, end_line, confidence in sym_rows:
                    tag = str(role_tag or "none")
                    if tag not in {"guard", "sanitizer", "sink", "helper", "none"}:
                        tag = "none"
                    cog5_conn.execute(
                        """
                        INSERT OR IGNORE INTO symbols (
                            symbol_id, fqname, type, role, file, line, end_line, snippet, confidence, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                        """,
                        (
                            str(sym_id),
                            str(fqname),
                            str(sym_type or "method"),
                            tag,
                            str(file_path),
                            max(1, int(start_line or 1)),
                            max(1, int(end_line or 1)),
                            float(confidence or 0.0),
                            now_iso,
                        ),
                    )
                
                seeded_symbol_ids = {str(sym[0]) for sym in sym_rows}
                for df in df_rows:
                    if str(df[0]) not in seeded_symbol_ids:
                        continue
                    cog5_conn.execute(
                        """
                        INSERT OR IGNORE INTO data_flow_edges (
                            symbol_id, target_var, source_expr, line, is_sanitized, sanitizer_fqname
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (str(df[0]), df[1], df[2], df[3], df[4], df[5])
                    )
            except sqlite3.Error as exc:
                _log.warning("Failed seeding Cog 3 symbols from %s: %s", cog3_db_path, exc)

        cog5_conn.commit()
        return inserted
    finally:
        cog5_conn.close()


def adapt_manifest_for_cog6(manifest: dict[str, Any]) -> dict[str, Any]:
    """Adapt Cog 1 workspace_manifest.json keys to Cog 6 WorkspaceManifest format."""
    slug = str(manifest.get("slug", "unknown-plugin"))
    version = str(manifest.get("version", "0.0.0"))
    included = manifest.get("included_php_files", [])
    file_index: list[str] = []
    for entry in included:
        if isinstance(entry, str):
            file_index.append(entry)
        elif isinstance(entry, dict):
            path_val = entry.get("path") or entry.get("rel_path") or entry.get("file")
            if path_val:
                file_index.append(str(path_val))

    adapted = dict(manifest)
    adapted.setdefault("workspace_id", f"{slug}-{version}")
    adapted.setdefault("archive_sha256", str(manifest.get("zip_sha256", "")))
    adapted.setdefault("wp_target_version", version)
    adapted.setdefault("vcs_ref", "HEAD")
    adapted.setdefault("file_index", file_index)
    return adapted


def adapt_eligibility_for_cog6(
    decision_payload: dict[str, Any],
    *,
    as_of: str | None = None,
) -> dict[str, Any]:
    """Adapt Cog 2 eligibility_decision.json keys to Cog 6 EligibilityDecision format."""
    decision = str(decision_payload.get("decision", "PARK"))
    if decision == "AUDIT":
        eligible_programs = ["wordfence", "patchstack"]
        in_scope_flag = True
    elif decision == "ROUTE_WORDFENCE":
        eligible_programs = ["wordfence"]
        in_scope_flag = True
    elif decision == "ROUTE_PATCHSTACK":
        eligible_programs = ["patchstack"]
        in_scope_flag = True
    elif decision == "REVIEW":
        eligible_programs = []
        in_scope_flag = False
    else:
        eligible_programs = []
        in_scope_flag = False

    reasons = decision_payload.get("reasons", [])
    exclusion_reason = ""
    if not in_scope_flag:
        if isinstance(reasons, list) and reasons:
            exclusion_reason = "; ".join(str(r) for r in reasons)
        else:
            exclusion_reason = f"Routed as {decision}"

    adapted = dict(decision_payload)
    adapted.setdefault("eligible_programs", eligible_programs)
    adapted.setdefault("in_scope_flag", in_scope_flag)
    adapted.setdefault("version_bounds", "")
    adapted.setdefault("exclusion_reason", exclusion_reason)
    adapted.setdefault("policy_snapshot_at", as_of or _utc_now_iso())
    return adapted


def adapt_survivors_for_cog6(
    survivor_records: list[dict[str, Any]],
    manifest: dict[str, Any],
) -> list[dict[str, Any]]:
    """Adapt Cog 5 survivor records to Cog 6 SurvivorFinding JSONL format."""
    software_name = str(manifest.get("plugin_name") or manifest.get("slug") or "")
    adapted_list: list[dict[str, Any]] = []
    seen_sink_keys: set[tuple[Any, ...]] = set()

    for rec in survivor_records:
        citations = rec.get("verified_citations") or []
        first_cite = citations[0] if citations and isinstance(citations[0], dict) else {}
        file_path = str(rec.get("file_path") or first_cite.get("file") or manifest.get("main_plugin_file") or "")
        line_start = int(rec.get("line_start") or first_cite.get("line") or 1)
        line_end = int(rec.get("line_end") or line_start)
        if line_end < line_start:
            line_end = line_start

        vuln_class = str(rec.get("vuln_class") or "UNKNOWN").upper()
        cwe = str(rec.get("cwe_candidate") or _VULN_TO_CWE.get(vuln_class, "CWE-862"))
        missing_control = str(
            rec.get("missing_control") or _VULN_TO_MISSING_CONTROL.get(vuln_class, "missing_security_control")
        )
        code_slice = str(
            rec.get("code_slice")
            or "\n".join(str(c.get("verbatim", "")) for c in citations if isinstance(c, dict) and c.get("verbatim"))
        )
        path_id = str(rec.get("path_id") or rec.get("finding_id") or "finding-unknown")
        rationale = str(rec.get("reachability_rationale") or rec.get("rationale") or "")
        sink_type = str(rec.get("sink_type") or rec.get("sink_symbol") or "unknown")
        dedupe_key = (file_path, line_start, sink_type, vuln_class)
        if dedupe_key in seen_sink_keys:
            continue
        seen_sink_keys.add(dedupe_key)

        adapted_list.append(
            {
                "finding_id": str(rec.get("finding_id") or path_id),
                "plugin_slug": str(rec.get("plugin_slug") or manifest.get("slug") or "unknown"),
                "software_name": str(rec.get("software_name") or software_name),
                "version": str(rec.get("version") or rec.get("plugin_version") or manifest.get("version") or "0.0.0"),
                "file_path": file_path,
                "line_start": line_start,
                "line_end": line_end,
                "sink_type": sink_type,
                "missing_control": missing_control,
                # Unknown stays unknown — never fabricate 'Unauthenticated' (report §3).
                "auth_context": str(rec.get("auth_context") or "unknown"),
                "cwe_candidate": cwe,
                "code_slice": code_slice,
                "vulnerability_type": str(rec.get("vulnerability_type") or vuln_class),
                "reachability_rationale": rationale,
                "impact_summary": str(
                    rec.get("impact_summary")
                    or f"Static audit flagged {vuln_class} candidate at {file_path}:{line_start} requiring maintainer review."
                ),
                "keywords": list(rec.get("keywords") or [vuln_class.lower(), str(rec.get("sink_symbol", ""))]),
                # Rich provenance carried through, not recomputed (report §3.1).
                "triage_mode": str(rec.get("triage_mode") or "unknown"),
                "engine_set": list(rec.get("engine_set") or []),
                "config_fingerprint": str(rec.get("config_fingerprint") or ""),
                "reachability_evaluated": bool(rec.get("reachability_evaluated", False)),
                "entrypoint": str(rec.get("entrypoint") or rec.get("entry_point") or ""),
                "actor": str(rec.get("actor") or rec.get("auth_context") or "unknown"),
                "guards_observed": list(rec.get("guards_observed") or rec.get("verified_citations") or []),
                "solver_provenance": dict(rec.get("solver_provenance") or {}),
                "verdict": str(rec.get("verdict") or "confirmed"),
                "score": rec.get("score", rec.get("confidence")),
                "path_id": path_id,
                # Item 6: dynamic/lab fields feed Cog6 packets (no more TODO PoCs for confirmed rows).
                "hypothesis_id": str(rec.get("hypothesis_id") or ""),
                "dynamic_verdict": str(rec.get("dynamic_verdict") or "unknown"),
                "lab_receipt": dict(rec.get("lab_receipt") or {}) if isinstance(rec.get("lab_receipt") or {}, dict) else {},
                "poc_text": str(rec.get("poc_text") or ""),
                "poc_environment": str(rec.get("poc_environment") or ""),
            }
        )

    return adapted_list


def _should_run(stage: str, stop_after: str) -> bool:
    return STAGES.index(stage) <= STAGES.index(stop_after)


def _skip_before(stage: str, entry_stage: str) -> bool:
    """True when `stage` ran in a prior invocation and must not re-run (S2)."""
    return STAGES.index(stage) < STAGES.index(entry_stage)


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")




def _echograph_installs(manifest):
    for key in ("active_installs", "active_installs_live"):
        val = manifest.get(key)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return int(val)
        if isinstance(val, str) and val.strip().isdigit():
            return int(val.strip())
    return None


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
        if graph_receipt is not None and storage.graph_shard is not None:
            compatibility_graph = storage.graph_shard.export_to(
                effective_config.out_dir / "cog3" / "code_graph.db"
            )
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


def engine_binary_status(config: PipelineConfig) -> dict[str, Any]:
    """Resolve requested external engines BEFORE Cog 1 (fail-fast, report §2).

    Returns {engine: {requested, binary, found}}; opengrep accepts the
    semgrep fallback binary, as the cog4 runner does.
    """
    specs = {
        "psalm": (config.run_psalm, ("psalm", "psalm.phar")),
        "opengrep": (config.run_opengrep, ("opengrep", "semgrep")),
        "phpstan": (config.run_phpstan, ("phpstan", "phpstan.phar")),
        "php_worker": (config.run_php_worker, ("php",)),
    }
    status: dict[str, Any] = {}
    for name, (requested, candidates) in specs.items():
        binary = next((b for b in candidates if shutil.which(b)), None)
        status[name] = {"requested": bool(requested), "binary": binary, "found": binary is not None}
    return status


def missing_requested_engines(config: PipelineConfig) -> list[str]:
    return [n for n, s in engine_binary_status(config).items() if s["requested"] and not s["found"]]


def stamp_survivor_provenance(
    records: list[dict[str, Any]], *, triage_mode: str, config_fingerprint: str,
    engine_set: list[str],
) -> list[dict[str, Any]]:
    """Stamp report §1 provenance on every Cog 5 survivor row (copies, no mutation)."""
    evaluated = triage_mode in ("real", "adapter")
    out: list[dict[str, Any]] = []
    for rec in records:
        row = dict(rec)
        row.setdefault("triage_mode", triage_mode)
        row.setdefault("engine_set", list(engine_set))
        row.setdefault("config_fingerprint", config_fingerprint)
        row.setdefault("reachability_evaluated", evaluated)
        out.append(row)
    return out



def _apply_cog7_dynamic_feedback(records, out_dir):
    """Item 6: feed Cog7 dynamic labels/closure back into Cog5 survivors.

    EchoSpider labels are candidate signals only (never promote alone);
    Cog7 closure verifications with a matching receipt promote (confirmed /
    verified_violation) or demote (refuted) the survivors whose entrypoint
    matches the label/closure entrypoint substring. Returns (kept, review, info).
    """
    info = {"labels": 0, "closure_verifications": 0, "promoted": 0, "demoted": 0}
    labels = []
    joined_path = Path(out_dir) / "cog7" / "echospider" / "joined_candidates.jsonl"
    if joined_path.is_file():
        for _line in joined_path.read_text(encoding="utf-8").splitlines():
            if _line.strip():
                try:
                    _rec = json.loads(_line)
                except ValueError:
                    continue
                if isinstance(_rec, dict):
                    labels.append(_rec.get("label_record") or _rec)
    labels_path = Path(out_dir) / "cog7" / "echospider" / "labels.jsonl"
    if labels_path.is_file() and not labels:
        for _line in labels_path.read_text(encoding="utf-8").splitlines():
            if _line.strip():
                try:
                    _rec = json.loads(_line)
                except ValueError:
                    continue
                if isinstance(_rec, dict):
                    labels.append(_rec)
    info["labels"] = len(labels)
    verifications = []
    closure_path = Path(out_dir) / "cog7" / "closure.json"
    if closure_path.is_file():
        try:
            _closure = json.loads(closure_path.read_text(encoding="utf-8"))
            if isinstance(_closure, dict):
                verifications = [v for v in (_closure.get("verifications") or []) if isinstance(v, dict)]
        except ValueError:
            verifications = []
    info["closure_verifications"] = len(verifications)
    if not labels and not verifications:
        return list(records), [], info
    from cog7_seven.echospider_pipeline import candidate_matches_label
    kept, review = [], []
    for rec in records:
        row = dict(rec)
        entry_txt = str(row.get("entry_point") or row.get("entrypoint") or "")
        cand = {"entrypoint": {"id": entry_txt, "callback": entry_txt}}
        matched_label = None
        for _lab in labels:
            try:
                if candidate_matches_label(cand, _lab):
                    matched_label = _lab
                    break
            except Exception:
                continue
        if matched_label is not None:
            row.setdefault("echospider_label", matched_label.get("label") or "")
            row.setdefault("dynamic_verdict", row.get("dynamic_verdict") or "unknown")
        verdict = None
        receipt = None
        for _v in verifications:
            _oid = str(_v.get("obligation_id") or "")
            _ep = _v.get("entrypoint") or {}
            _ep_id = str(_ep.get("id") or _ep.get("callback") or "") if isinstance(_ep, dict) else str(_ep or "")
            if (_ep_id and _ep_id in entry_txt) or (matched_label is not None and _oid and _v.get("matches_obligation")):
                _verdict = str(_v.get("verdict") or "").lower()
                if _verdict in {"confirmed", "verified_violation"} and _v.get("receipt"):
                    verdict = "confirmed"
                    receipt = {"source": "cog7_closure", "lab_id": _v.get("lab_id"), "receipt": _v.get("receipt"), "obligation_id": _oid}
                    break
                if _verdict in {"refuted", "refuted_by_lab"} and _v.get("receipt"):
                    verdict = "refuted"
                    receipt = {"source": "cog7_closure", "lab_id": _v.get("lab_id"), "receipt": _v.get("receipt"), "obligation_id": _oid}
                    break
        if verdict == "refuted":
            info["demoted"] += 1
            row["dynamic_verdict"] = "refuted"
            row["lab_receipt"] = receipt
            review.append({"path_id": str(row.get("path_id") or ""), "disposition": "REVIEW",
                           "reasons": ["cog7 closure refutation: " + str(receipt)],
                           "file_path": str(row.get("file_path") or ""),
                           "sink_symbol": str(row.get("sink_symbol") or ""),
                           "entry_point": entry_txt})
            continue
        if verdict == "confirmed":
            info["promoted"] += 1
            row["dynamic_verdict"] = "confirmed"
            row["lab_receipt"] = receipt
            try:
                row["confidence"] = max(float(row.get("confidence") or 0), 0.95)
            except (TypeError, ValueError):
                pass
            _poc = str(receipt)
            if not row.get("poc_text"):
                row["poc_text"] = "Cog7 closure CONFIRMED (lab_id=" + str(receipt.get("lab_id")) + " receipt=" + str(receipt.get("receipt"))[:16] + "...)"
            if not row.get("poc_environment"):
                row["poc_environment"] = "isolated local lab (Cog7 closure)"
        kept.append(row)
    return kept, review, info


def split_mock_survivors(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mock rows never become Cog 6 findings: (verified, mock) partition."""
    verified, mock = [], []
    for rec in records:
        (mock if rec.get("triage_mode") == "mock" or rec.get("reachability_evaluated") is False else verified).append(rec)
    return verified, mock


def _handlers_label(records: list[dict[str, Any]]) -> list[str]:
    return sorted({str(r.get("entry_point") or r.get("path_id") or "") for r in records if (r.get("entry_point") or r.get("path_id"))})


def _record_stage_spans(
    config: PipelineConfig,
    run_manifest: dict[str, Any],
    summary: PipelineSummary,
) -> None:
    """Write per-stage spans when WP_AUDIT_TRACE_FILE is configured."""
    tracer = tracer_from_env()
    if tracer.path is None:
        return
    from datetime import datetime as _dt

    fmt = "%Y-%m-%dT%H:%M:%SZ"
    for stage, info in (run_manifest.get("stages") or {}).items():
        if not isinstance(info, dict):
            continue
        duration_ms = 0.0
        started = info.get("started_at")
        finished = info.get("finished_at")
        if started and finished:
            try:
                duration_ms = (
                    _dt.strptime(finished, fmt) - _dt.strptime(started, fmt)
                ).total_seconds() * 1000.0
            except ValueError:
                duration_ms = 0.0
        tracer.record(
            stage=str(stage),
            name=f"{stage}.run",
            duration_ms=duration_ms,
            attrs={
                "plugin_slug": summary.plugin_slug,
                "status": info.get("status"),
                "warnings": len(info.get("warnings") or []),
            },
        )


def _run_echospider(
    config: PipelineConfig,
    out_dir: Path,
    summary: "PipelineSummary",
    plugin_slug: str,
    plugin_version: str,
    plugin_zip: Path | None = None,
) -> None:
    """Run EchoSpider streamline (activation/crawl/labels/join) into cog7."""
    import os

    enabled = config.echospider_enable or os.environ.get("WP_AUDIT_ECHOSPIDER", "").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if not enabled:
        return
    from cog7_seven.echospider_pipeline import EchoSpiderConfig, run_echospider_pipeline

    cfg = EchoSpiderConfig(
        base_url=config.echospider_base_url,
        plugin_slug=plugin_slug,
        plugin_version=plugin_version,
        out_dir=out_dir / "cog7" / "echospider",
        roles=tuple(config.echospider_roles),
        accounts_path=config.echospider_accounts,
        path=config.echospider_path,
        budget_ms=config.echospider_budget_ms,
        container=config.echospider_container,
        plugin_zip=plugin_zip,
        findings_path=config.echospider_findings,
    )
    if config.echospider_daemon is not None:
        cfg.daemon_path = config.echospider_daemon
    if config.echospider_worker is not None:
        cfg.worker_path = config.echospider_worker
    result = run_echospider_pipeline(cfg)
    summary.stages["echospider"] = result.summary
    s = result.summary
    summary.counts["echospider_status"] = s.get("status", "unknown")
    summary.counts["echospider_events"] = int(s.get("events", 0) or 0)
    summary.counts["echospider_labels"] = int(s.get("labels", 0) or 0)
    summary.counts["echospider_joined"] = int(s.get("static_join_matches", 0) or 0)
    summary.counts["echospider_obligations"] = int(s.get("obligations", 0) or 0)
    for key, value in result.artifacts.items():
        summary.artifacts[f"echospider_{key}"] = value


def _run_scanner_bridge(config: PipelineConfig, out_dir: Path, summary: "PipelineSummary") -> None:
    """Run the optional fast scanner and map findings into EchoGraph candidates.

    Writes cog7/scanner_findings.ndjson, cog7/scanner_candidates.jsonl,
    cog7/obligations.jsonl, and cog7/closure.json when lab results are supplied.
    Never promotes a scanner candidate to verified; closure requires a matching
    isolated-lab receipt and binding.
    """
    import os

    from cog7_seven.closure import close_from_lab_results
    from cog7_seven.scanner_bridge import (
        bindings_for_lab,
        findings_to_candidates,
        load_findings,
        obligations_for_candidates,
        run_scanner_binary,
    )

    enabled = config.scanner_enable or os.environ.get("WP_AUDIT_SCANNER_BRIDGE", "").strip().lower() in {
        "1", "true", "yes", "on"
    }
    if not enabled:
        return

    cog7_out = out_dir / "cog7"
    cog7_out.mkdir(parents=True, exist_ok=True)
    findings_path = config.scanner_findings
    if findings_path is None and config.scanner_binary is not None and config.scanner_manifest is not None:
        findings_path = cog7_out / "scanner_findings.ndjson"
        proc = run_scanner_binary(config.scanner_binary, config.scanner_manifest, findings_path)
        if proc.returncode != 0:
            summary.stages["scanner_bridge"] = {
                "status": "FAILED",
                "error": (proc.stderr or proc.stdout)[:500],
            }
            return
    if findings_path is None or not Path(findings_path).is_file():
        summary.stages["scanner_bridge"] = {"status": "SKIPPED", "reason": "no findings input"}
        return

    findings = load_findings(findings_path)
    candidates, unknown = findings_to_candidates(findings)
    candidates_path = cog7_out / "scanner_candidates.jsonl"
    with candidates_path.open("w", encoding="utf-8") as handle:
        for candidate in candidates:
            handle.write(json.dumps(candidate, sort_keys=True) + "\n")

    specs = obligations_for_candidates(candidates)
    obligations_path = cog7_out / "obligations.jsonl"
    with obligations_path.open("w", encoding="utf-8") as handle:
        for spec in specs:
            from cog7_seven.obligations import obligation_candidate
            handle.write(json.dumps(obligation_candidate(spec), sort_keys=True) + "\n")

    closure_path = cog7_out / "closure.json"
    if config.scanner_lab_results is not None and Path(config.scanner_lab_results).is_file():
        lab = json.loads(Path(config.scanner_lab_results).read_text(encoding="utf-8"))
        if isinstance(lab, dict):
            lab = [lab]
        bindings = bindings_for_lab(lab, candidates)
        graph, obligation_records, closure = close_from_lab_results(
            lab, specs, bindings,
            trusted_keys=config.scanner_lab_trusted_keys)
        closure_path.write_text(json.dumps(closure.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary.counts["scanner_candidates"] = len(candidates)
        summary.counts["scanner_obligations"] = len(specs)
        summary.counts["scanner_verified"] = int(closure.summary.get("verified", 0))
        summary.stages["scanner_bridge"] = {
            "status": "OK",
            "findings": len(findings),
            "candidates": len(candidates),
            "obligations": len(specs),
            "verified": int(closure.summary.get("verified", 0)),
            "unknown_reasons": list(closure.summary.get("unknown_reasons", [])),
            "artifacts": [str(candidates_path), str(obligations_path), str(closure_path)],
        }
    else:
        summary.counts["scanner_candidates"] = len(candidates)
        summary.counts["scanner_obligations"] = len(specs)
        summary.stages["scanner_bridge"] = {
            "status": "OK",
            "findings": len(findings),
            "candidates": len(candidates),
            "obligations": len(specs),
            "verified": 0,
            "artifacts": [str(candidates_path), str(obligations_path)],
        }
    if unknown:
        summary.stages["scanner_bridge"]["unknown_reasons"] = unknown
    summary.artifacts["scanner_candidates"] = str(candidates_path)
    summary.artifacts["scanner_obligations"] = str(obligations_path)
    if closure_path.is_file():
        summary.artifacts["scanner_closure"] = str(closure_path)


def _pipeline_config_hash(config: PipelineConfig) -> str:
    import os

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


def _run_pipeline(config: PipelineConfig, storage: StorageContext) -> PipelineSummary:
    """Execute the full defensive WordPress plugin auditing pipeline (Cogs 1 -> 6)."""
    if config.stop_after not in STAGES:
        raise ValueError(f"Invalid stop_after stage: {config.stop_after!r}; expected one of {STAGES}")
    if config.plugin_zip is None and config.plugin_dir is None:
        raise ValueError("One of --plugin-zip or --plugin-dir is required.")
    if config.plugin_zip is not None and config.plugin_dir is not None:
        raise ValueError("Specify only one of --plugin-zip or --plugin-dir.")
    if config.triage_mode not in ("mock", "adapter", "real"):
        raise ValueError(
            f"Unsupported triage mode: {config.triage_mode!r}; use 'mock', 'real', or 'adapter'.")
    if config.triage_mode == "adapter" and config.triage_adapter is None:
        raise ValueError("triage_mode='adapter' requires triage_adapter hook.")
    # Report §2.1: fail fast before plugin 1 if a requested engine binary is missing.
    _missing_engines = missing_requested_engines(config)
    if _missing_engines:
        _log.warning("Requested engines missing on PATH (fail-fast): %s", _missing_engines)
        raise RuntimeError(
            "Requested evidence engine(s) not found on PATH: " + ", ".join(_missing_engines)
            + ". Install them or disable the flag; refusing to run degraded and warn per-plugin.")

    source_path = config.plugin_zip or config.plugin_dir
    assert source_path is not None
    source_label = config.slug or (source_path.stem if source_path.is_file() else source_path.name) or "unknown"
    storage.begin_run(
        source_path=source_path,
        slug=source_label,
        version=config.expected_version or "unknown",
        config_hash=_pipeline_config_hash(config),
        job_payload={"source": str(source_path.resolve()), "stop_after": config.stop_after},
    )

    out_dir = config.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    _stage_starts: dict = {}
    _stage_ends: dict = {}
    summary = PipelineSummary(
        offline=config.offline,
        triage_mode=config.triage_mode,
        stop_after=config.stop_after,
        launcher=config.launcher,
    )
    summary._stage_starts = _stage_starts
    summary._stage_ends = _stage_ends
    _stage_starts["cog1"] = time.monotonic()
    run_state = RunEvidence.create(
        out_dir,
        run_id=config.run_id,
        offline=config.offline,
        stop_after=config.stop_after,
    )
    run_state.stage_event_callback = storage.record_stage
    summary.run_id = run_state.run_id
    summary.run_manifest_path = str(run_state.manifest_path)
    summary.artifacts["run_manifest"] = str(run_state.manifest_path)
    from cog1_intake.sieve import feature_enabled as _sieve_feature_enabled
    from cog3_graph.actor_lattice import feature_enabled as _actor_feature_enabled
    from cog3_graph.summaries import feature_enabled as _summaries_feature_enabled
    from cog4_gates.guard_prover import feature_enabled as _guard_feature_enabled
    from cog4_gates.nonce_exposure import feature_enabled as _nonce_feature_enabled
    from cog4_gates.mass_assignment import feature_enabled as _mass_feature_enabled
    from cog4_gates.value_domain import feature_enabled as _value_domain_feature_enabled
    from cog4_gates.file_model import feature_enabled as _file_model_feature_enabled
    from cog4_gates.sql_context import feature_enabled as _sql_context_feature_enabled
    from cog3_graph.state_flow import feature_enabled as _state_flow_feature_enabled
    from cog4_gates.type_juggling import feature_enabled as _type_juggling_feature_enabled
    from cog5_agent.closure import feature_enabled as _closure_feature_enabled
    from cog5_agent.chain_synth import feature_enabled as _chain_feature_enabled
    from cog5_agent.sibling_diff import feature_enabled as _sibling_feature_enabled
    from .variant_miner import feature_enabled as _variant_feature_enabled
    from .triage import feature_enabled as _triage_feature_enabled

    run_state.manifest["execution"].update(
        launcher=config.launcher,
        triage_mode=config.triage_mode,
        run_psalm=config.run_psalm,
        run_opengrep=config.run_opengrep,
        run_phpstan=config.run_phpstan,
        run_php_worker=config.run_php_worker,
        opengrep_full_sweep=config.opengrep_full_sweep,
        zip_stream_sieve_ast_cache=_sieve_feature_enabled(),
        actor_lattice_registration_solver=_actor_feature_enabled(),
        guard_dominance_prover=_guard_feature_enabled(),
        active_learning_triage_slice=_triage_feature_enabled(),
        hook_mediated_summaries=_summaries_feature_enabled(),
        nonce_exposure_graph=_nonce_feature_enabled(),
        mass_assignment_key_control=_mass_feature_enabled(),
        sanitizer_context_value_domain=_value_domain_feature_enabled(),
        upload_executability_path_model=_file_model_feature_enabled(),
        sql_query_context_solver=_sql_context_feature_enabled(),
        second_order_state_flow=_state_flow_feature_enabled(),
        type_juggling_oracle=_type_juggling_feature_enabled(),
        closure_completeness_solver=_closure_feature_enabled(),
        chain_to_compromise_synthesizer=_chain_feature_enabled(),
        sibling_handler_asymmetry=_sibling_feature_enabled(),
        patch_variant_miner=_variant_feature_enabled(),
    )
    root = _repo_root()
    stub_contract = json.loads(
        (root / "cog3_graph" / "wp_stubs_contract.json").read_text(encoding="utf-8")
    )
    run_state.update_metadata(
        versions={
            "gate_source_sha256": hash_path(root / "cog4_gates" / "gates.py")[0],
            "ruleset_sha256": hash_path(root / "cog4_gates" / "rules")[0],
            "wp_stub_contract_version": str(stub_contract.get("contract_version", "unknown")),
            "external_tools": {
                "psalm": {"requested": config.run_psalm, "status": "not_run"},
                "opengrep": {"requested": config.run_opengrep, "status": "not_run"},
                "phpstan": {"requested": config.run_phpstan, "status": "not_run"},
                "php_worker": {"requested": config.run_php_worker, "status": "not_run"},
            },
        },
        cache_provenance={
            "incremental_requested": config.incremental,
            "registry_diff_available": False,
            "changed_files_sha256": "",
        },
    )

    # ── Cog 1: Intake, Canonicalizer & Noise Filter ───────────────────────────
    cog1_out = out_dir / "cog1"
    intake_result = execute_stage_operation(
        run_state,
        "cog1",
        lambda: run_intake(
            IntakeRequest(
                out_dir=cog1_out,
                slug=config.slug,
                zip_path=config.plugin_zip.resolve() if config.plugin_zip else None,
                source_dir=config.plugin_dir.resolve() if config.plugin_dir else None,
                expected_version=config.expected_version,
                offline=config.offline,
                storage_context=storage,
            )
        ),
        artifacts=lambda result: {
            "workspace_manifest": (result.manifest_path, "workspace_manifest"),
            "workspace": (result.workspace_path, "php_workspace"),
        },
        coverage=lambda result: {
            "included_php_files": len(result.manifest.get("included_php_files", [])),
            "excluded_paths": len(result.manifest.get("excluded_paths", [])),
        },
        warnings=lambda result: [
            str(warning) for warning in result.manifest.get("warnings", [])
        ],
    )
    manifest: dict[str, Any] = dict(intake_result.manifest)
    if config.metadata_override:
        for key in ("active_installs", "active_installs_live", "last_updated",
                    "wp_org_listed", "download_link", "metadata_fetched_at",
                    "metadata_stale"):
            if key in config.metadata_override:
                manifest[key] = config.metadata_override[key]
        if manifest.get("active_installs") is not None:
            manifest["active_installs_live"] = manifest["active_installs"]
        effective_manifest_path = out_dir / "cog2" / "manifest_effective.json"
        _write_json(effective_manifest_path, manifest)
        summary.artifacts["manifest_effective"] = str(effective_manifest_path)

    summary.plugin_slug = intake_result.slug
    summary.plugin_version = intake_result.version
    run_state.set_plugin_identity(
        slug=intake_result.slug,
        version=intake_result.version,
        source_sha256=str(storage.artifact_sha256 or manifest.get("zip_sha256") or hash_path(intake_result.workspace_path)[0]),
        workspace_path=intake_result.workspace_path,
    )
    included_php_count = len(manifest.get("included_php_files", []))
    excluded_count = len(manifest.get("excluded_paths", []))
    summary.stages["cog1"] = {
        "status": "OK",
        "workspace_path": str(intake_result.workspace_path),
        "manifest_path": str(intake_result.manifest_path),
        "included_php_files": included_php_count,
        "excluded_paths": excluded_count,
    }
    _stage_ends["cog1"] = time.monotonic()
    _stage_starts["cog2"] = _stage_ends["cog1"]
    summary.counts["files_ingested"] = included_php_count
    summary.counts["files_excluded"] = excluded_count
    summary.counts["vendor_hashes"] = len(manifest.get("vendor_hashes", []))
    summary.artifacts["workspace_manifest"] = str(intake_result.manifest_path)

    # Optional Plan 02 zip-stream sieve (feature-flagged). It streams the ZIP
    # without extraction and records a read-only decision summary for review.
    if _sieve_feature_enabled():
        if config.plugin_zip is not None:
            from cog1_intake.sieve import sieve_plugin_zip

            sieve_result, _sieve_occurrences = sieve_plugin_zip(config.plugin_zip)
            sieve_path = out_dir / "cog1" / "sieve_result.json"
            _write_json(sieve_path, sieve_result)
            summary.artifacts["sieve_result"] = str(sieve_path)
            summary.counts["sieve_decision"] = sieve_result["decision"]
            summary.counts["sieve_php_files"] = sieve_result["php_files"]
            summary.counts["sieve_entrypoint_hits"] = len(sieve_result["entrypoint_hits"])
            summary.counts["sieve_sink_hits"] = len(sieve_result["sink_hits"])
            summary.counts["sieve_guard_hits"] = len(sieve_result["guard_hits"])
            summary.stages["cog1"]["sieve"] = {
                "decision": sieve_result["decision"],
                "decision_reason": sieve_result["decision_reason"],
                "receipt": sieve_result["receipt"],
            }
        else:
            summary.counts["sieve_decision"] = "skipped_no_zip"

    from .evidence_wiring import wire_optional_evidence

    # Item 7: one shared tree read threaded into every analyser below
    # (evidence wiring + Cog4 builtin/CPG/Echograph). Fallback to disk
    # reads inside each analyser when this is empty/unavailable.
    try:
        from cog3_graph.php_texts import load_php_texts as _load_php_texts
        _shared_php_texts = _load_php_texts(intake_result.workspace_path) or None
    except Exception:  # noqa: BLE001 - legacy disk fallback stays correct
        _shared_php_texts = None
    wire_optional_evidence(
        out_dir=out_dir,
        workspace=intake_result.workspace_path,
        summary=summary,
        php_texts=_shared_php_texts,
    )
    if config.skip_if_seen:
        from .registry import RegistryStore

        artifact_sha256 = storage.artifact_sha256
        with RegistryStore.from_control_db(storage.control) as canonical:
            already_audited = canonical.should_skip(
                intake_result.slug,
                intake_result.version,
                zip_sha256=artifact_sha256,
            )
        legacy = _legacy_registry(config, storage)
        if not already_audited and legacy is not None:
            with legacy:
                already_audited = legacy.should_skip(
                    intake_result.slug,
                    intake_result.version,
                    zip_sha256=artifact_sha256,
                )
        if already_audited:
            summary.stages["registry"] = {"status": "SKIPPED_ALREADY_AUDITED"}
            _finalize_summary(summary, out_dir)
            return summary

    # Optional fast-scanner bridge (Go/PHP utility). Default off.
    if config.scanner_enable:
        _run_scanner_bridge(config, out_dir, summary)

    # Optional EchoSpider browser exploration streamline. Default off.
    if config.echospider_enable:
        _run_echospider(
            config, out_dir, summary, intake_result.slug, intake_result.version,
            config.plugin_zip,
        )

    if not _should_run("cog2", config.stop_after):
        _finalize_summary(summary, out_dir)
        return summary

    # ── Cog 2: Stage 0 Eligibility & Scope Routing Engine ─────────────────────
    cog2_out = out_dir / "cog2"
    cog2_out.mkdir(parents=True, exist_ok=True)
    effective_policy_dir = _prepare_policy_dir(
        base_policy_dir=_repo_root() / "policies",
        program_policy=config.program_policy.resolve() if config.program_policy else None,
        own_bounty=config.own_bounty,
        plugin_slug=intake_result.slug,
        target_dir=cog2_out / "effective_policies",
    )
    as_of_date = parse_iso_date(config.as_of) if config.as_of else None
    bundle = load_policy_bundle(
        effective_policy_dir,
        as_of=as_of_date,
        mvdp_index_path=config.mvdp_index.resolve() if config.mvdp_index else None,
    )
    bundle = _apply_wordfence_decjan_override(
        bundle, config.wordfence_decjan_mode
    )
    decision_path = cog2_out / "eligibility_decision.json"

    def run_cog2_operation():
        result = evaluate_plugin(manifest, bundle)
        decision_path.write_text(result.to_json(), encoding="utf-8")
        return result

    decision = execute_stage_operation(
        run_state,
        "cog2",
        run_cog2_operation,
        required_artifacts=("workspace_manifest",),
        artifacts=lambda _: {
            "eligibility_decision": (decision_path, "eligibility_decision"),
            **(
                {"manifest_effective": (out_dir / "cog2" / "manifest_effective.json", "effective_manifest")}
                if (out_dir / "cog2" / "manifest_effective.json").is_file()
                else {}
            ),
        },
        coverage=lambda result: {
            "decision": str(result.decision),
            "policy_version": str(result.policy_version),
        },
    )
    decision_payload: dict[str, Any] = json.loads(decision_path.read_text(encoding="utf-8"))

    summary.stages["cog2"] = {
        "status": "OK",
        "decision": decision_payload.get("decision"),
        "policy_version": decision_payload.get("policy_version"),
        "mvdp_status": decision_payload.get("mvdp_status"),
        "install_risk_flag": decision_payload.get("install_risk_flag"),
    }
    _stage_ends["cog2"] = time.monotonic()
    _stage_starts["cog3"] = _stage_ends["cog2"]
    summary.counts["eligibility_verdict"] = decision_payload.get("decision")
    summary.artifacts["eligibility_decision"] = str(decision_path)

    if config.skip_parked and decision_payload.get("decision") == "PARK":
        summary.stages["cog2"]["skipped_downstream"] = True
        _finalize_summary(summary, out_dir)
        return summary

    if not _should_run("cog3", config.stop_after):
        _finalize_summary(summary, out_dir)
        return summary

    incremental_rel_files: list[str] | None = None
    if config.incremental:
        from .registry import RegistryStore

        with RegistryStore.from_control_db(storage.control) as reg:
            latest = reg.get_latest_version(intake_result.slug)
        if latest is None:
            legacy = _legacy_registry(config, storage)
            if legacy is not None:
                with legacy:
                    latest = legacy.get_latest_version(intake_result.slug)
                    if latest and latest.get("version") and latest["version"] != intake_result.version:
                        prev_ver = str(latest["version"])
                        diff = legacy.diff_versions(intake_result.slug, prev_ver, intake_result.version)
                    else:
                        diff = None
            else:
                diff = None
        else:
            with RegistryStore.from_control_db(storage.control) as reg:
                if latest.get("version") and latest["version"] != intake_result.version:
                    prev_ver = str(latest["version"])
                    diff = reg.diff_versions(intake_result.slug, prev_ver, intake_result.version)
                else:
                    diff = None
        if diff is not None:
            incremental_rel_files = sorted(set(diff.added + diff.changed))
            changed_digest = hashlib.sha256(
                json.dumps(incremental_rel_files, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            run_state.update_metadata(
                cache_provenance={
                    "registry_diff_available": True,
                    "changed_files": incremental_rel_files,
                    "changed_files_sha256": changed_digest,
                }
            )
            summary.stages["registry_diff"] = {
                "status": "OK",
                "prev_version": prev_ver,
                "added": len(diff.added),
                "changed": len(diff.changed),
                "removed": len(diff.removed),
                "unchanged": diff.unchanged_count,
            }
            summary.counts["incremental_changed_files"] = len(incremental_rel_files)

    # ── Cog 3: SQLite Code Graph & AST Surface Indexer ────────────────────────
    cog3_out = out_dir / "cog3"
    cog3_out.mkdir(parents=True, exist_ok=True)
    graph_port = storage.graph_for_run()
    cog3_db_path = graph_port.db_path
    compatibility_graph_path = cog3_out / "code_graph.db"
    stubs_dir = cog3_out / "stubs"
    indexer = Cog3Indexer(
        manifest_path=str(intake_result.manifest_path),
        eligibility_path=str(decision_path),
        db_path=str(cog3_db_path),
        stubs_dir=str(stubs_dir),
        graph_port=graph_port,
        indexed_at=graph_port.created_at,
        receipt_dir=cog3_out,
        prefer_php_bridge=config.prefer_php_bridge,
        allow_python_fallback=config.allow_python_fallback,
        allow_tree_sitter_fallback=config.allow_tree_sitter_fallback,
        require_php_bridge=config.require_php_bridge,
    )
    def run_cog3_operation():
        if config.cog3_timeout_seconds:
            import time as _t, threading as _th
            _box: dict[str, Any] = {}
            def _target():
                try:
                    _box["result"] = indexer.run(incremental=config.incremental)
                except Exception as _e:  # noqa: BLE001
                    _box["error"] = _e
            _thd = _th.Thread(target=_target, daemon=True, name="cog3-budget")
            _t0 = _t.monotonic(); _thd.start(); _thd.join(config.cog3_timeout_seconds)
            if _thd.is_alive():
                raise TimeoutError(f"Cog 3 exceeded {config.cog3_timeout_seconds}s budget (report §5.3); partial graph stamped incomplete")
            if "error" in _box:
                raise _box["error"]
            result = _box["result"]
            _log.warning("Cog 3 finished in %.1fs (budget %ss)", _t.monotonic() - _t0, config.cog3_timeout_seconds)
        else:
            result = indexer.run(incremental=config.incremental)
        graph_port.export_to(compatibility_graph_path)
        return result

    index_res = execute_stage_operation(
        run_state,
        "cog3",
        run_cog3_operation,
        required_artifacts=("eligibility_decision",),
        artifacts=lambda result: {
            "code_graph_db": (compatibility_graph_path, "sqlite_code_graph_compatibility_export"),
            "stubs_dir": (stubs_dir, "generated_wordpress_stubs"),
            **(
                {"php_bridge_receipts": (Path(result.bridge_receipt_path), "hash_chained_parser_receipts")}
                if result.bridge_receipt_path
                else {}
            ),
            **(
                {"php_bridge_receipts_duckdb": (Path(result.bridge_receipt_duckdb_path), "duckdb_bridge_receipts")}
                if result.bridge_receipt_duckdb_path
                else {}
            ),
        },
        coverage=lambda result: {
            "engine": result.engine,
            "files_indexed": result.files_indexed,
            "symbols_count": result.symbols_count,
            "entry_points_count": result.entry_points_count,
            "semantic_facts_count": result.semantic_facts_count,
            "cache_invalidated": result.cache_invalidated,
            "cache_invalidation_reason": result.cache_invalidation_reason,
            "php_bridge": {
                "status": result.bridge_status,
                "protocol_version": result.bridge_protocol_version,
                "php_version": result.bridge_php_version,
                "parser_version": result.bridge_parser_version,
                "cgroup_mode": result.bridge_cgroup_mode,
                "tree_sitter_version": result.bridge_tree_sitter_version,
                "tree_sitter_fallback_files": result.bridge_tree_sitter_fallback_files,
                "worker_count": result.bridge_worker_count,
                "requests": result.bridge_requests,
                "partial_files": result.bridge_partial_files,
                "restarts": result.bridge_restarts,
                "receipt_count": result.bridge_receipt_count,
                "receipt_chain_sha256": result.bridge_receipt_chain_hash,
                "duckdb_receipts_status": result.bridge_receipt_duckdb_status,
                "quarantined_files": result.bridge_quarantined_files,
                "metrics": result.bridge_metrics,
                "errors": result.bridge_errors[:100],
                "stderr_summary": result.bridge_stderr_summary,
            },
        },
        warnings=lambda result: (
            ["DEGRADED: Cog 3 did not produce this result with the canonical PHP bridge "
             f"(bridge_status={result.bridge_status}; reasons={getattr(result, 'degraded_reasons', [])}). "
             "Python/tree-sitter fallback or partial parsing was used; see cog3_php_bridge coverage in the run manifest."]
            if getattr(result, "degraded", False)
            else []
        ),
        status=lambda result: (
            "incomplete" if getattr(result, "degraded", False) else "succeeded"
        ),
    )
    run_state.update_metadata(
        versions={
            "cog3_bridge_protocol": index_res.bridge_protocol_version,
            "cog3_php_version": index_res.bridge_php_version,
            "cog3_parser_version": index_res.bridge_parser_version,
            "cog3_cgroup_mode": index_res.bridge_cgroup_mode,
            "cog3_tree_sitter_version": index_res.bridge_tree_sitter_version,
        },
        coverage={
            "cog3_php_bridge": {
                "status": index_res.bridge_status,
                "degraded": index_res.degraded,
                "degraded_label": "degraded" if index_res.degraded else "canonical",
                "degraded_reasons": index_res.degraded_reasons,
                "degraded_files": index_res.degraded_files[:200],
                "partial_files": index_res.bridge_partial_files,
                "requests": index_res.bridge_requests,
                "receipt_count": index_res.bridge_receipt_count,
                "receipt_chain_sha256": index_res.bridge_receipt_chain_hash,
                "duckdb_receipts_status": index_res.bridge_receipt_duckdb_status,
                "tree_sitter_version": index_res.bridge_tree_sitter_version,
                "tree_sitter_fallback_files": index_res.bridge_tree_sitter_fallback_files,
                "quarantined_files": index_res.bridge_quarantined_files,
                "metrics": index_res.bridge_metrics,
            }
        },
        cache_provenance={
            "cog3_fingerprint": index_res.cache_fingerprint,
            "cog3_invalidated": index_res.cache_invalidated,
            "cog3_invalidation_reason": index_res.cache_invalidation_reason,
            "cog3_fingerprint_components": index_res.cache_fingerprint_components,
        }
    )
    summary.degraded = index_res.degraded
    summary.degraded_reasons = list(index_res.degraded_reasons)
    summary.degraded_label = "degraded" if index_res.degraded else "canonical"
    summary.stages["cog3"] = {
        "status": "INCOMPLETE" if index_res.degraded else "OK",
        "degraded": index_res.degraded,
        "degraded_label": "degraded" if index_res.degraded else "canonical",
        "degraded_reasons": index_res.degraded_reasons,
        "degraded_files": index_res.degraded_files[:200],
        "engine": index_res.engine,
        "files_indexed": index_res.files_indexed,
        "symbols_count": index_res.symbols_count,
        "entry_points_count": index_res.entry_points_count,
        "call_edges_count": index_res.call_edges_count,
        "stubs_generated": index_res.stubs_generated,
        "php_bridge": {
            "status": index_res.bridge_status,
            "protocol_version": index_res.bridge_protocol_version,
            "php_version": index_res.bridge_php_version,
            "parser_version": index_res.bridge_parser_version,
            "cgroup_mode": index_res.bridge_cgroup_mode,
            "tree_sitter_version": index_res.bridge_tree_sitter_version,
            "tree_sitter_fallback_files": index_res.bridge_tree_sitter_fallback_files,
            "worker_count": index_res.bridge_worker_count,
            "requests": index_res.bridge_requests,
            "partial_files": index_res.bridge_partial_files,
            "restarts": index_res.bridge_restarts,
            "receipt_count": index_res.bridge_receipt_count,
            "receipt_chain_sha256": index_res.bridge_receipt_chain_hash,
            "duckdb_receipts_status": index_res.bridge_receipt_duckdb_status,
            "quarantined_files": index_res.bridge_quarantined_files,
            "metrics": index_res.bridge_metrics,
            "errors": index_res.bridge_errors[:100],
            "stderr_summary": index_res.bridge_stderr_summary,
        },
    }
    _stage_ends["cog3"] = time.monotonic()
    _stage_starts["cog4"] = _stage_ends["cog3"]
    summary.counts["graph_nodes"] = index_res.symbols_count + index_res.entry_points_count
    summary.counts["graph_symbols"] = index_res.symbols_count
    summary.counts["graph_entry_points"] = index_res.entry_points_count
    summary.counts["graph_edges"] = index_res.call_edges_count
    summary.counts["stubs_generated"] = index_res.stubs_generated
    summary.counts["semantic_facts"] = index_res.semantic_facts_count
    summary.artifacts["code_graph_db"] = str(compatibility_graph_path)
    summary.artifacts["stubs_dir"] = str(stubs_dir)
    if index_res.bridge_receipt_path:
        summary.artifacts["php_bridge_receipts"] = index_res.bridge_receipt_path
    if index_res.bridge_receipt_duckdb_path:
        summary.artifacts["php_bridge_receipts_duckdb"] = index_res.bridge_receipt_duckdb_path

    if not _should_run("cog4", config.stop_after):
        _finalize_summary(summary, out_dir)
        return summary

    # ── Cog 4: Static Analysis & Receipt-Backed Kill-Gate Engine ──────────────
    cog4_out = out_dir / "cog4"
    cog4_out.mkdir(parents=True, exist_ok=True)
    cog4_db_path = cog4_out / "gates.db"
    # Auto-enable Dec-Jan mode when the wordfence-slowdown active window is
    # in effect (per the as_of date). This is separate from the manual
    # --wordfence-decjan-mode CLI flag; the policy loader selects
    # wordfence-slowdown based on the date, and we sync the mode here.
    wordfence_decjan_mode = bool(
        config.wordfence_decjan_mode
        or getattr(bundle, "wordfence_window_name", "") == "wordfence-slowdown"
    )
    cog4_summary_path = cog4_out / "cog4_summary.json"

    def run_cog4_operation():
        result = run_cog4_pipeline(
            db_path=cog4_db_path,
            workspace=intake_result.workspace_path,
            eligibility_path=decision_path,
            graph_db_path=cog3_db_path,
            stubs_dir=stubs_dir,
            use_psalm=config.run_psalm,
            use_opengrep=config.run_opengrep,
            use_phpstan=config.run_phpstan,
            use_php_worker=config.run_php_worker,
            use_echograph=config.run_echograph,
            echograph_slug=intake_result.slug,
            echograph_version=intake_result.version,
            echograph_installs=_echograph_installs(manifest),
            echograph_lab_base_url=config.echograph_lab_base_url,
            echograph_lab_events_path=config.echograph_lab_events_path,
            echograph_lab_ledger_path=config.echograph_lab_ledger_path,
            php_texts=_shared_php_texts,
            use_builtin=True,
            rel_files=incremental_rel_files,
            opengrep_full_sweep=config.opengrep_full_sweep,
            upstream_fingerprint=index_res.cache_fingerprint,
            raw_artifact_run_id=run_state.run_id,
            wordfence_decjan_mode=wordfence_decjan_mode,
            graph_port=graph_port,
        )
        _write_json(cog4_summary_path, result.to_dict())
        connection = sqlite3.connect(str(cog4_db_path))
        try:
            verification = verify_cog4_chain(connection)
        finally:
            connection.close()
        return result, verification

    def cog4_stage_status(result):
        cog4_result, verification = result
        requested_engines = {
            "builtin": True,
            "psalm": config.run_psalm,
            "opengrep": config.run_opengrep,
            "phpstan": config.run_phpstan,
            "php_worker": config.run_php_worker,
            "echograph": config.run_echograph,
            "cpg": True,
        }
        # php_worker "incomplete" is partial dynamic coverage by design,
        # not a failure: it must not stamp the whole Cog4 INCOMPLETE.
        # Witness-only engines (phpstan/echograph) use completed_* statuses.
        complete_witness_statuses = {"completed", "completed_with_witnesses", "completed_no_witnesses"}
        def _engine_complete(name, state):
            if name == "php_worker":
                return state in {"completed", "incomplete", "completed_partial"}
            if name in ("phpstan", "echograph"):
                return state in complete_witness_statuses or state == "completed_with_warnings"
            return state == "completed"
        incomplete_engine = any(
            not _engine_complete(name, state)
            for name, state in cog4_result.engine_statuses.items()
            if requested_engines.get(name, False)
        )
        return "incomplete" if incomplete_engine or not verification.ok else "succeeded"

    cog4_summary, c4_verify = execute_stage_operation(
        run_state,
        "cog4",
        run_cog4_operation,
        required_artifacts=("code_graph_db", "eligibility_decision"),
        artifacts=lambda value: {
            "cog4_db": (cog4_db_path, "sqlite_gate_database"),
            "cog4_summary": (cog4_summary_path, "cog4_stage_summary"),
            **{
                f"{name}_raw_sarif": (Path(report["path"]), "raw_analyzer_sarif")
                for name, report in value[0].raw_analyzer_reports.items()
            },
        },
        coverage=lambda result: {
            "mode": result[0].coverage_mode,
            "engines": result[0].engine_statuses,
            "details": result[0].coverage_details,
            "witness_count": result[0].witness_count,
            "witness_evidence": result[0].witness_evidence,
            "cache_invalidated": result[0].cache_invalidated,
            "cache_invalidation_reason": result[0].cache_invalidation_reason,
            "graph_facts_count": result[0].graph_facts_count,
        },
        warnings=lambda result: list(result[0].warnings),
        status=cog4_stage_status,
    )

    summary.stages["cog4"] = {
        "status": (
            "CHAIN_ERROR" if not c4_verify.ok
            else "INCOMPLETE" if run_state.manifest["stages"]["cog4"]["status"] == "incomplete"
            else "OK"
        ),
        "total_paths": cog4_summary.total_candidates,
        "killed_paths": cog4_summary.killed_count,
        "open_paths": cog4_summary.open_count,
        "merged_duplicate_paths": getattr(cog4_summary, "merged_duplicate_count", 0),
        "merged_duplicates": getattr(cog4_summary, "merged_duplicates", []),
        "chain_status": c4_verify.status,
        "receipts_count": c4_verify.length,
        "receipt_schema_version": COG4_RECEIPT_SCHEMA_VERSION,
        "engines": cog4_summary.engine_statuses,
        "coverage_mode": cog4_summary.coverage_mode,
        "coverage_details": cog4_summary.coverage_details,
        "cache_invalidated": cog4_summary.cache_invalidated,
        "cache_invalidation_reason": cog4_summary.cache_invalidation_reason,
        "witness_count": cog4_summary.witness_count,
        "witness_evidence": cog4_summary.witness_evidence,
        "graph_facts_count": cog4_summary.graph_facts_count,
    }
    if config.run_echograph:
        _echo_sum = getattr(cog4_summary, "echograph_summary", {}) or {}
        summary.stages["cog4"]["echograph"] = _echo_sum
        summary.counts["echograph_candidates"] = int(_echo_sum.get("candidates") or 0)
        if _echo_sum.get("candidates_path"):
            summary.artifacts["echograph_candidates"] = str(_echo_sum["candidates_path"])
    _stage_ends["cog4"] = time.monotonic()
    _stage_starts["cog5"] = _stage_ends["cog4"]
    summary.counts["graph_paths"] = cog4_summary.total_candidates
    summary.counts["killed_paths"] = cog4_summary.killed_count
    summary.counts["open_paths_after_cog4"] = cog4_summary.open_count
    summary.counts["merged_duplicate_paths"] = getattr(cog4_summary, "merged_duplicate_count", 0)
    summary.receipt_chain = {
        "ok": c4_verify.ok,
        "status": c4_verify.status,
        "schema_version": COG4_RECEIPT_SCHEMA_VERSION,
        "cog4_gates": {
            "ok": c4_verify.ok,
            "status": c4_verify.status,
            "length": c4_verify.length,
            "failed_seq": c4_verify.failed_seq,
            "reason": c4_verify.reason,
        },
    }
    summary.artifacts["cog4_db"] = str(cog4_db_path)
    summary.artifacts["cog4_summary"] = str(cog4_summary_path)
    for analyzer_name, report in cog4_summary.raw_analyzer_reports.items():
        summary.artifacts[f"{analyzer_name}_raw_sarif"] = str(report["path"])
    run_state.update_metadata(
        versions={
            "cog4_receipt_schema_version": COG4_RECEIPT_SCHEMA_VERSION,
            "cog4_receipt_schema_sha256": hash_path(
                Path(__file__).resolve().parents[1] / "cog4_gates" / "gate_receipt.schema.json"
            )[0],
            "external_tools": {
                "psalm": {
                    "requested": config.run_psalm,
                    "status": cog4_summary.engine_statuses.get("psalm", "not_requested"),
                    "version": cog4_summary.external_tool_versions.get("psalm", "not_requested"),
                },
                "opengrep": {
                    "requested": config.run_opengrep,
                    "status": cog4_summary.engine_statuses.get("opengrep", "not_requested"),
                    "version": cog4_summary.external_tool_versions.get("opengrep", "not_requested"),
                },
                "phpstan": {
                    "requested": config.run_phpstan,
                    "status": cog4_summary.engine_statuses.get("phpstan", "not_requested"),
                    "version": cog4_summary.external_tool_versions.get("phpstan", "not_requested"),
                },
                "php_worker": {
                    "requested": config.run_php_worker,
                    "status": cog4_summary.engine_statuses.get("php_worker", "not_requested"),
                    "version": cog4_summary.external_tool_versions.get("php_worker", "not_requested"),
                    "coverage": cog4_summary.coverage_details.get("php_worker", "not_requested"),
                },
                "echograph": {
                    "requested": config.run_echograph,
                    "status": cog4_summary.engine_statuses.get("echograph", "not_requested"),
                    "version": (getattr(cog4_summary, "echograph_summary", {}) or {}).get("status", "not_requested"),
                },
            }
        },
        coverage={
            "status": "incomplete" if run_state.manifest["stages"]["cog4"]["status"] == "incomplete" else "complete",
            "mode": cog4_summary.coverage_mode,
            "details": cog4_summary.coverage_details,
        },
        cache_provenance={
            "cog4_fingerprint": cog4_summary.cache_fingerprint,
            "cog4_invalidated": cog4_summary.cache_invalidated,
            "cog4_invalidation_reason": cog4_summary.cache_invalidation_reason,
            "cog4_fingerprint_components": cog4_summary.cache_fingerprint_components,
        },
        receipt_chain={
            "status": c4_verify.status,
            "verified": c4_verify.ok,
            "schema_version": COG4_RECEIPT_SCHEMA_VERSION,
            "components": {
                "cog4_gates": {
                    "status": c4_verify.status,
                    "length": c4_verify.length,
                    "schema_version": COG4_RECEIPT_SCHEMA_VERSION,
                }
            },
        },
    )

    if not _should_run("cog5", config.stop_after):
        _finalize_summary(summary, out_dir)
        return summary

    # ── Cog 5: Agent Harness, 4 Primitives & Disproof-First Triage Loop ───────
    cog5_out = out_dir / "cog5"
    cog5_out.mkdir(parents=True, exist_ok=True)
    cog5_db_path = cog5_out / "agent.db"
    run_state.start_stage(
        "cog5",
        required_artifacts=("cog4_db", "code_graph_db", "eligibility_decision"),
    )
    bridged_count = bridge_cog4_open_paths_to_cog5_db(
        cog4_db_path=cog4_db_path,
        cog5_db_path=cog5_db_path,
        plugin_slug=intake_result.slug,
        plugin_version=intake_result.version,
        source_hash=str(storage.artifact_sha256 or manifest.get("zip_sha256", "")),
        cog3_db_path=cog3_db_path,
    )
    raw_survivors_path = cog5_out / "survivors_raw.jsonl"
    conn = connect_db(str(cog5_db_path))
    try:
        init_cog5_db(conn)
        tracker = TokenBudgetTracker(max_tokens=config.max_tokens)
        primitives = Cog5Primitives(
            conn=conn,
            workspace_dir=str(intake_result.workspace_path),
            budget_tracker=tracker,
            dry_run=False,
        )
        if config.triage_adapter is not None:
            adapter = config.triage_adapter
        elif config.triage_mode == "real":
            adapter = RealTriageAdapter(
                eligibility=decision_payload,
                dedupe_checker=DedupeChecker.from_caches(
                    wordfence_cache=str(config.wordfence_cache) if config.wordfence_cache else None,
                    osv_cache=str(config.osv_cache) if config.osv_cache else None,
                    github_cache=str(config.github_cache) if config.github_cache else None,
                ),
                plugin_slug=intake_result.slug,
                plugin_version=intake_result.version,
                require_eligibility=True,
                require_dedupe=True,
            )
        else:
            _log.warning(
                "TRIAGE MODE MOCK IN EFFECT: DeterministicMockAdapter pattern "
                "matching only — reachability NOT evaluated; survivors are "
                "MOCK_UNVERIFIED review-only rows, never findings. "
                "Use triage_mode='real' for reachability-backed triage.")
            adapter = DeterministicMockAdapter()
        loop = Cog5Loop(
            primitives=primitives,
            adapter=adapter,
            context_lines=config.context_lines,
            graph_port=graph_port,
        )
        cog5_result = loop.run()
        # Report §1/§3: stamp provenance; verified-only reaches Cog 6.
        # Mock rows go to survivors.mock.jsonl AND review_queue — never dropped silently,
        # never presented as findings.
        _engines = engine_binary_status(config)
        _engine_set = [n for n, s in _engines.items() if s["found"]]
        _fp = str(getattr(cog4_summary, "cache_fingerprint", "") or _pipeline_config_hash(config))
        cog5_result.survivor_records = stamp_survivor_provenance(
            cog5_result.survivor_records, triage_mode=config.triage_mode,
            config_fingerprint=_fp, engine_set=_engine_set)
        # Item 6: Cog7 dynamic feedback (labels/closure) promotes/demotes
        # Cog5 survivors before they reach Cog6. Refuted rows park in review.
        try:
            _kept, _demoted_review, _dyn_info = _apply_cog7_dynamic_feedback(cog5_result.survivor_records, out_dir)
            cog5_result.survivor_records = _kept
            cog5_result.review_records.extend(_demoted_review)
            summary.counts["cog7_dynamic_feedback"] = _dyn_info
            if _dyn_info.get("labels") or _dyn_info.get("closure_verifications"):
                _log.info("Cog7 dynamic feedback: %s", _dyn_info)
        except Exception as _exc:  # noqa: BLE001 - feedback must not break the pipeline
            _log.warning("Cog7 dynamic feedback skipped: %s", _exc)
        verified_records, mock_records = split_mock_survivors(cog5_result.survivor_records)
        cog5_result.survivor_records = verified_records
        cog5_result.survivors_count = len(verified_records)
        if mock_records:
            _log.warning(
                "TRIAGE ENGINE IN EFFECT: %s (mock/pattern triage; reachability NOT evaluated; "
                "%d survivor(s) routed to review_queue as MOCK_UNVERIFIED, never findings)",
                config.triage_mode, len(mock_records))
        for _m in mock_records:
            cog5_result.review_records.append({
                "path_id": str(_m.get("path_id") or ""),
                "disposition": "MOCK_UNVERIFIED",
                "reasons": ["mock triage: reachability not evaluated; not a finding (report §1)"],
                "file_path": str(_m.get("file_path") or ""),
                "sink_symbol": str(_m.get("sink_symbol") or ""),
                "entry_point": str(_m.get("entry_point") or ""),
            })
        cog5_result.review_count = len(cog5_result.review_records)
        write_survivors(raw_survivors_path, verified_records)
        mock_survivors_path = cog5_out / "survivors.mock.jsonl"
        write_survivors(mock_survivors_path, mock_records)
        review_path = cog5_out / "review_queue.jsonl"
        with review_path.open("w", encoding="utf-8") as fh:
            for rec in cog5_result.review_records:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        c5_chain_ok, c5_chain_len, c5_chain_msg = verify_cog5_chain(conn)
    finally:
        conn.close()

    overall_ok = c4_verify.ok and bool(c5_chain_ok)
    summary.stages["cog5"] = {
        "status": "OK" if c5_chain_ok else "CHAIN_ERROR",
        "bridged_open_paths": bridged_count,
        "paths_processed": cog5_result.paths_inspected,
        "survivors_count": cog5_result.survivors_count,
        "disproved_count": cog5_result.disproved_count,
        "review_count": cog5_result.review_count,
        "errors_count": cog5_result.errors_count,
        "tokens_used": cog5_result.tokens_used,
        "retries_used": cog5_result.retries_used,
        "receipt_chain_tip": cog5_result.receipt_chain_tip,
    }
    _stage_ends["cog5"] = time.monotonic()
    _stage_starts["cog6"] = _stage_ends["cog5"]
    summary.counts["survivor_verdicts"] = cog5_result.survivors_count
    summary.counts["kill_verdicts"] = cog5_result.disproved_count
    summary.counts["review_parked"] = cog5_result.review_count
    summary.counts["tokens_used"] = cog5_result.tokens_used
    # Report §6 run-quality metrics in pipeline_summary (mechanically diffable).
    _kills = dict(getattr(cog4_summary, "kills_by_gate", {}) or {})
    _total_kills = sum(int(v) for v in _kills.values()) or 1
    summary.counts["run_quality"] = {
        "triage_mode": config.triage_mode,
        "cog4_total_candidates": int(getattr(cog4_summary, "total_candidates", 0) or 0),
        "cog4_open": int(getattr(cog4_summary, "open_count", 0) or 0),
        "cog4_killed": int(getattr(cog4_summary, "killed_count", 0) or 0),
        "kills_by_gate": _kills,
        "g0_share": round(int(_kills.get("G0", 0)) / _total_kills, 4),
        "survivor_handlers": _handlers_label(cog5_result.survivor_records),
        "survivor_handler_count": len(_handlers_label(cog5_result.survivor_records)),
        "mock_survivors": len(mock_records) if 'mock_records' in dir() else 0,
        "pct_auth_context_known": (
            round(100.0 * sum(1 for r in cog5_result.survivor_records if r.get("auth_context") not in (None, "", "unknown")) / len(cog5_result.survivor_records), 1)
            if cog5_result.survivor_records else 0.0),
        "engine_status": engine_binary_status(config),
        "missing_requested_engines": missing_requested_engines(config),
        "cog4_cache_fingerprint": str(getattr(cog4_summary, "cache_fingerprint", "") or ""),
        "review_queue_count": cog5_result.review_count,
    }
    summary.receipt_chain = {
        "ok": overall_ok,
        "status": "VERIFY_OK" if overall_ok else "CHAIN_ERROR",
        "cog4_gates": summary.receipt_chain["cog4_gates"],
        "cog5_agent": {
            "ok": bool(c5_chain_ok),
            "status": "VERIFY_OK" if c5_chain_ok else "CHAIN_ERROR",
            "length": int(c5_chain_len),
            "detail": str(c5_chain_msg),
        },
    }
    summary.artifacts["cog5_db"] = str(cog5_db_path)
    summary.artifacts["survivors_raw_jsonl"] = str(raw_survivors_path)
    summary.artifacts["review_queue_jsonl"] = str(review_path)
    c5_warnings = [
        f"Cog 5 reported {cog5_result.errors_count} candidate-processing error(s)."
    ] if cog5_result.errors_count else []
    run_state.finish_stage(
        "cog5",
        status="succeeded" if c5_chain_ok and not cog5_result.errors_count else "incomplete",
        artifacts={
            "cog5_db": (cog5_db_path, "sqlite_triage_database"),
            "survivors_raw_jsonl": (raw_survivors_path, "survivor_records"),
            "survivors_mock_jsonl": (mock_survivors_path, "mock_survivor_records"),
            "review_queue_jsonl": (review_path, "review_queue"),
        },
        coverage={
            "paths_bridged": bridged_count,
            "paths_processed": cog5_result.paths_inspected,
            "survivors": cog5_result.survivors_count,
            "disproved": cog5_result.disproved_count,
            "review": cog5_result.review_count,
            "errors": cog5_result.errors_count,
        },
        warnings=c5_warnings,
    )
    run_state.update_metadata(
        receipt_chain={
            "status": summary.receipt_chain["status"],
            "verified": overall_ok,
            "components": {
                "cog4_gates": summary.receipt_chain["cog4_gates"],
                "cog5_agent": summary.receipt_chain["cog5_agent"],
            },
        }
    )

    if not _should_run("cog6", config.stop_after):
        wire_optional_evidence(
            out_dir=out_dir,
            workspace=intake_result.workspace_path,
            summary=summary,
            php_texts=_shared_php_texts,
        )
        _finalize_summary(summary, out_dir)
        return summary

    # ── Cog 6: Pre-Filing Dedupe, Packet Builder & Remediation Exporter ───────
    cog6_out = out_dir / "cog6"
    cog6_out.mkdir(parents=True, exist_ok=True)
    run_state.start_stage(
        "cog6",
        required_artifacts=("survivors_raw_jsonl", "eligibility_decision"),
    )
    adapted_manifest_path = cog6_out / "manifest_for_cog6.json"
    adapted_eligibility_path = cog6_out / "eligibility_for_cog6.json"
    adapted_survivors_path = cog6_out / "survivors.jsonl"

    _write_json(adapted_manifest_path, adapt_manifest_for_cog6(manifest))
    _write_json(adapted_eligibility_path, adapt_eligibility_for_cog6(decision_payload, as_of=config.as_of))
    adapted_survivors = adapt_survivors_for_cog6(cog5_result.survivor_records, manifest)
    with adapted_survivors_path.open("w", encoding="utf-8") as fh:
        for rec in adapted_survivors:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    cog6_summary = run_cog6_pipeline(
        survivors_path=adapted_survivors_path,
        eligibility_path=adapted_eligibility_path,
        manifest_path=adapted_manifest_path,
        out_dir=cog6_out,
        offline=config.offline,
        state_db=cog6_out / "workflow.db",
        wordfence_cache=str(config.wordfence_cache) if config.wordfence_cache else None,
        osv_cache=str(config.osv_cache) if config.osv_cache else None,
        github_cache=str(config.github_cache) if config.github_cache else None,
        scaffold_lab_packs=config.scaffold_lab_packs,
        raw_analyzer_reports=cog4_summary.raw_analyzer_reports,
        raw_analyzer_root=out_dir,
    )

    dedupe_verdicts: dict[str, int] = {}
    dedupe_unknown_reasons: dict[str, int] = {}
    for item in cog6_summary.get("items", []):
        if isinstance(item, dict):
            verdict = str(item.get("dedupe", {}).get("verdict", "UNKNOWN"))
            dedupe_verdicts[verdict] = dedupe_verdicts.get(verdict, 0) + 1
            if "UNKNOWN" in verdict:
                # Report §3.3: name WHICH check went UNKNOWN, don't flatten it.
                _d = item.get("dedupe", {}) if isinstance(item.get("dedupe"), dict) else {}
                for _g in list(_d.get("connector_gaps") or []) + list(item.get("connector_gaps") or []):
                    dedupe_unknown_reasons[str(_g)[:200]] = dedupe_unknown_reasons.get(str(_g)[:200], 0) + 1
                if not _d.get("connector_gaps") and not item.get("connector_gaps"):
                    dedupe_unknown_reasons["UNKNOWN (no connector gap detail supplied)"] = \
                        dedupe_unknown_reasons.get("UNKNOWN (no connector gap detail supplied)", 0) + 1

    packets_written = list(cog6_summary.get("packets_written", []))
    summary.stages["cog6"] = {
        "status": "INCOMPLETE" if dedupe_verdicts.get("DEDUPE_UNKNOWN", 0) else "OK",
        "findings_count": cog6_summary.get("findings_count", 0),
        "dedupe_verdicts": dedupe_verdicts,
        "dedupe_unknown_reasons": dedupe_unknown_reasons,
        "packets_written_count": len(packets_written),
        "auto_submitted": bool(cog6_summary.get("auto_submitted", False)),
    }
    _stage_ends["cog6"] = time.monotonic()
    summary.counts["dedupe_verdicts"] = dedupe_verdicts
    summary.counts["dedupe_unknown_reasons"] = dedupe_unknown_reasons
    summary.counts["packets_written"] = len(packets_written)
    summary.artifacts["survivors_jsonl"] = str(adapted_survivors_path)
    summary.artifacts["sarif"] = str(cog6_summary.get("sarif_path", ""))
    summary.artifacts["remediation_jsonl"] = str(cog6_summary.get("remediation_jsonl_path", ""))
    summary.artifacts["dedupe_summary"] = str(cog6_out / "dedupe_summary.json")
    summary.artifacts["workflow_db"] = str(cog6_summary.get("state_db_path", ""))
    raw_analyzer_bundle = cog6_summary.get("raw_analyzer_reports", {})
    for analyzer_name, report in raw_analyzer_bundle.items():
        summary.artifacts[f"{analyzer_name}_raw_sarif_bundle"] = str(cog6_out / str(report["path"]))
    if cog6_summary.get("raw_analyzer_manifest_path"):
        summary.artifacts["raw_analyzer_manifest"] = str(cog6_summary["raw_analyzer_manifest_path"])
    cog6_artifacts = {
        "manifest_for_cog6": (adapted_manifest_path, "cog6_manifest"),
        "eligibility_for_cog6": (adapted_eligibility_path, "cog6_eligibility"),
        "survivors_jsonl": (adapted_survivors_path, "cog6_survivors"),
    }
    for artifact_name, artifact_path, artifact_type in (
        ("sarif", Path(str(cog6_summary.get("sarif_path", ""))), "sarif_2_1_0"),
        ("remediation_jsonl", Path(str(cog6_summary.get("remediation_jsonl_path", ""))), "remediation_records"),
        ("dedupe_summary", cog6_out / "dedupe_summary.json", "dedupe_summary"),
        ("workflow_db", Path(str(cog6_summary.get("state_db_path", ""))), "sqlite_workflow_database"),
        ("raw_analyzer_manifest", Path(str(cog6_summary.get("raw_analyzer_manifest_path", ""))), "raw_analyzer_manifest"),
    ):
        if artifact_path.is_file():
            cog6_artifacts[artifact_name] = (artifact_path, artifact_type)
    for analyzer_name, report in raw_analyzer_bundle.items():
        analyzer_path = cog6_out / str(report.get("path", ""))
        if analyzer_path.is_file():
            cog6_artifacts[f"{analyzer_name}_raw_sarif_bundle"] = (analyzer_path, "raw_analyzer_sarif")
    unknown_dedupe = dedupe_verdicts.get("DEDUPE_UNKNOWN", 0) > 0
    raw_report_warnings = [str(warning) for warning in cog6_summary.get("raw_analyzer_warnings", [])]
    incomplete_cog6 = unknown_dedupe or bool(raw_report_warnings)
    run_state.finish_stage(
        "cog6",
        status="incomplete" if incomplete_cog6 else "succeeded",
        artifacts=cog6_artifacts,
        coverage={
            "findings": int(cog6_summary.get("findings_count", 0) or 0),
            "dedupe_verdicts": dedupe_verdicts,
            "unknown_dedupe_count": dedupe_verdicts.get("DEDUPE_UNKNOWN", 0),
        },
        warnings=(
            (["One or more dedupe checks are UNKNOWN; no clean conclusion is implied."] if unknown_dedupe else [])
            + raw_report_warnings
        ),
    )

    wire_optional_evidence(
        out_dir=out_dir,
        workspace=intake_result.workspace_path,
        summary=summary,
        php_texts=_shared_php_texts if "_shared_php_texts" in dir() else None,
    )
    _finalize_summary(summary, out_dir)
    return summary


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
            if run_state.manifest.get("status") != "failed":
                run_state.set_status("incomplete")
            summary.counts["receipt_error"] = str(exc)
            summary.artifacts.pop("run_receipt", None)
            _write_json(summary_path, summary.to_dict())
            raise

    # Quick-wins S8.7: wire dashboard_export into finalize (best-effort;
    # never breaks the pipeline) and print a review-reason histogram.
    try:
        from collections import Counter as _Counter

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
    }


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
    # triage_mode stamp so receipt cog5.triage_mode is populated (single-stage cog5 records none)
    try:
        receipt_path = write_run_receipt(
            {}, state.manifest, run_dir, _repo_root() / "policies",
            launcher=str((state.manifest.get("execution") or {}).get("launcher") or "stage_api"),
        )
    except ReceiptValidationError as exc:
        if state.manifest.get("status") != "failed":
            state.set_status("incomplete")
        (run_dir / "pipeline_summary.json").write_text(
            json.dumps({"schema_version": "1.0.0", "run_id": state.run_id, "status": "incomplete",
                        "counts": {"receipt_error": str(exc)}, "artifacts": {}}, indent=2, sort_keys=True) + chr(10),

            encoding="utf-8",
        )
        raise
    return receipt_path


def execute_cog_stage(stage: str, run_dir: Path, arguments: dict[str, Any]) -> dict[str, Any]:
    """Execute exactly one requested Cog after validating run identity and prerequisites."""
    if stage not in STAGE_ORDER:
        raise RunContractError(f"Unknown stage: {stage!r}")
    if not isinstance(arguments, dict):
        raise RunContractError("Stage arguments must be a JSON object.")
    run_dir = Path(run_dir).resolve()

    if stage == "cog1":
        if (run_dir / "run_manifest.json").exists():
            raise RunContractError("A run manifest already exists here; use a later Cog operation to resume it.")
        from cog1_intake.pipeline import IntakeRequest, run_intake

        plugin_dir = arguments.get("plugin_dir")
        plugin_zip = arguments.get("plugin_zip")
        if bool(plugin_dir) == bool(plugin_zip):
            raise RunContractError("Provide exactly one of plugin_dir or plugin_zip for Cog 1.")
        state = RunEvidence.create(
            run_dir,
            run_id=arguments.get("run_id"),
            offline=True,
            stop_after="cog6",
        )
        state.manifest["execution"]["launcher"] = str(arguments.get("launcher") or "stage_api")
        state.write()
        output_dir = run_dir / "cog1"
        result = execute_stage_operation(
            state,
            "cog1",
            lambda: run_intake(
                IntakeRequest(
                    out_dir=output_dir,
                    slug=str(arguments["slug"]) if arguments.get("slug") else None,
                    zip_path=Path(plugin_zip) if plugin_zip else None,
                    source_dir=Path(plugin_dir) if plugin_dir else None,
                    expected_version=(str(arguments["expected_version"]) if arguments.get("expected_version") else None),
                    offline=True,
                )
            ),
            artifacts=lambda intake: {
                "workspace_manifest": (intake.manifest_path, "workspace_manifest"),
                "workspace": (intake.workspace_path, "php_workspace"),
            },
            coverage=lambda intake: {
                "included_php_files": len(intake.manifest.get("included_php_files", [])),
                "excluded_paths": len(intake.manifest.get("excluded_paths", [])),
                "disposition": intake.disposition,
            },
            warnings=lambda intake: [str(item) for item in intake.manifest.get("warnings", [])],
        )
        state.set_plugin_identity(
            slug=result.slug,
            version=result.version,
            source_sha256=str(result.manifest.get("zip_sha256") or hash_path(result.workspace_path)[0]),
            workspace_path=result.workspace_path,
        )
        state.manifest["execution"]["intake_run_id"] = result.run_id
        state.manifest["execution"]["intake_disposition"] = result.disposition
        state.write()
        return _operation_payload(
            state,
            stage,
            {"slug": result.slug, "version": result.version, "disposition": result.disposition},
        )

    state = _run_state_for_operation(run_dir, arguments)

    if stage == "cog2":
        from cog2_eligibility.evaluator import evaluate_plugin
        from cog2_eligibility.policy_loader import load_policy_bundle, parse_iso_date

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        output_dir = run_dir / "cog2"
        output_dir.mkdir(parents=True, exist_ok=True)
        policy_override = Path(arguments["program_policy"]) if arguments.get("program_policy") else None
        effective_policy_dir = _prepare_policy_dir(
            base_policy_dir=_repo_root() / "policies",
            program_policy=policy_override,
            own_bounty=bool(arguments.get("own_bounty", False)),
            plugin_slug=str(manifest.get("slug", "")),
            target_dir=output_dir / "effective_policies",
        )
        as_of = parse_iso_date(str(arguments["as_of"])) if arguments.get("as_of") else None
        bundle = load_policy_bundle(
            effective_policy_dir,
            as_of=as_of,
            mvdp_index_path=Path(arguments["mvdp_index"]) if arguments.get("mvdp_index") else None,
        )
        decision_path = output_dir / "eligibility_decision.json"

        def evaluate():
            decision = evaluate_plugin(manifest, bundle)
            decision_path.write_text(decision.to_json(), encoding="utf-8")
            return decision

        decision = execute_stage_operation(
            state,
            stage,
            evaluate,
            required_artifacts=("workspace_manifest",),
            artifacts=lambda _: {"eligibility_decision": (decision_path, "eligibility_decision")},
            coverage=lambda item: {"decision": str(item.decision), "policy_version": str(item.policy_version)},
        )
        if policy_override is not None:
            state.update_metadata(versions={"policy_override_sha256": hash_path(policy_override)[0]})
        return _operation_payload(
            state,
            stage,
            {"decision": str(decision.decision), "eligible_classes": list(decision.eligible_classes)},
            evidence=[{"kind": "eligibility_reason", "text": reason} for reason in decision.reasons[:50]],
        )

    if stage == "cog3":
        from cog3_graph.indexer import Cog3Indexer

        manifest_ref = state.manifest["artifacts"].get("workspace_manifest")
        if not manifest_ref:
            raise RunContractError("Cog 3 requires the workspace_manifest artifact.")
        manifest_path = state.resolve_artifact(str(manifest_ref["path"]))
        decision_ref = state.manifest["artifacts"].get("eligibility_decision")
        if not decision_ref:
            raise RunContractError("Cog 3 requires the eligibility_decision artifact.")
        decision_path = state.resolve_artifact(str(decision_ref["path"]))
        output_dir = run_dir / "cog3"
        db_path = output_dir / "code_graph.db"
        stubs_dir = output_dir / "stubs"
        output_dir.mkdir(parents=True, exist_ok=True)
        indexer = Cog3Indexer(manifest_path, decision_path, db_path, stubs_dir)
        result = execute_stage_operation(
            state,
            stage,
            lambda: indexer.run(incremental=bool(arguments.get("incremental", False))),
            required_artifacts=("workspace_manifest", "eligibility_decision"),
            artifacts=lambda item: {
                "code_graph_db": (db_path, "sqlite_code_graph"),
                "stubs_dir": (stubs_dir, "generated_wordpress_stubs"),
                **(
                    {"php_bridge_receipts": (Path(item.bridge_receipt_path), "hash_chained_parser_receipts")}
                    if item.bridge_receipt_path
                    else {}
                ),
            },
            coverage=lambda item: {
                "engine": item.engine,
                "files_indexed": item.files_indexed,
                "symbols": item.symbols_count,
                "entry_points": item.entry_points_count,
                "cache_invalidated": item.cache_invalidated,
                "cache_invalidation_reason": item.cache_invalidation_reason,
                "php_bridge": {
                    "status": item.bridge_status,
                    "protocol_version": item.bridge_protocol_version,
                    "php_version": item.bridge_php_version,
                    "parser_version": item.bridge_parser_version,
                    "cgroup_mode": item.bridge_cgroup_mode,
                    "tree_sitter_version": item.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": item.bridge_tree_sitter_fallback_files,
                    "worker_count": item.bridge_worker_count,
                    "requests": item.bridge_requests,
                    "partial_files": item.bridge_partial_files,
                    "restarts": item.bridge_restarts,
                    "receipt_count": item.bridge_receipt_count,
                    "receipt_chain_sha256": item.bridge_receipt_chain_hash,
                    "duckdb_receipts_status": item.bridge_receipt_duckdb_status,
                    "quarantined_files": item.bridge_quarantined_files,
                    "metrics": item.bridge_metrics,
                    "errors": item.bridge_errors[:100],
                    "stderr_summary": item.bridge_stderr_summary,
                },
            },
            warnings=lambda item: (
                ["DEGRADED: Cog 3 did not produce this result with the canonical PHP bridge "
                 f"(bridge_status={item.bridge_status}; reasons={getattr(item, 'degraded_reasons', [])}). "
                 "Python/tree-sitter fallback or partial parsing was used; see cog3_php_bridge coverage in the run manifest."]
                if getattr(item, "degraded", False)
                else []
            ),
            status=lambda item: (
                "incomplete" if getattr(item, "degraded", False) else "succeeded"
            ),
        )
        state.update_metadata(
            versions={
                "cog3_bridge_protocol": result.bridge_protocol_version,
                "cog3_php_version": result.bridge_php_version,
                "cog3_parser_version": result.bridge_parser_version,
                "cog3_cgroup_mode": result.bridge_cgroup_mode,
                "cog3_tree_sitter_version": result.bridge_tree_sitter_version,
                "cog3_duckdb_receipts_status": result.bridge_receipt_duckdb_status,
            },
            coverage={
                "cog3_php_bridge": {
                    "status": result.bridge_status,
                    "degraded": result.degraded,
                    "degraded_label": "degraded" if result.degraded else "canonical",
                    "degraded_reasons": result.degraded_reasons,
                    "degraded_files": result.degraded_files[:200],
                    "partial_files": result.bridge_partial_files,
                    "requests": result.bridge_requests,
                    "receipt_count": result.bridge_receipt_count,
                    "receipt_chain_sha256": result.bridge_receipt_chain_hash,
                    "duckdb_receipts_status": result.bridge_receipt_duckdb_status,
                    "tree_sitter_version": result.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": result.bridge_tree_sitter_fallback_files,
                    "quarantined_files": result.bridge_quarantined_files,
                    "metrics": result.bridge_metrics,
                }
            },
            cache_provenance={
                "cog3_fingerprint": result.cache_fingerprint,
                "cog3_invalidated": result.cache_invalidated,
                "cog3_invalidation_reason": result.cache_invalidation_reason,
                "cog3_fingerprint_components": result.cache_fingerprint_components,
            }
        )
        return _operation_payload(
            state,
            stage,
            {
                "engine": result.engine,
                "files_indexed": result.files_indexed,
                "symbols": result.symbols_count,
                "entry_points": result.entry_points_count,
                "semantic_facts": result.semantic_facts_count,
                "php_bridge": {
                    "status": result.bridge_status,
                    "degraded": result.degraded,
                    "degraded_label": "degraded" if result.degraded else "canonical",
                    "degraded_reasons": result.degraded_reasons,
                    "protocol_version": result.bridge_protocol_version,
                    "php_version": result.bridge_php_version,
                    "parser_version": result.bridge_parser_version,
                    "cgroup_mode": result.bridge_cgroup_mode,
                    "tree_sitter_version": result.bridge_tree_sitter_version,
                    "tree_sitter_fallback_files": result.bridge_tree_sitter_fallback_files,
                    "worker_count": result.bridge_worker_count,
                    "requests": result.bridge_requests,
                    "partial_files": result.bridge_partial_files,
                    "restarts": result.bridge_restarts,
                    "receipt_count": result.bridge_receipt_count,
                    "receipt_chain_sha256": result.bridge_receipt_chain_hash,
                    "quarantined_files": result.bridge_quarantined_files,
                    "metrics": result.bridge_metrics,
                    "errors": result.bridge_errors[:100],
                },
            },
        )

    if stage == "cog4":
        import sqlite3

        from cog4_gates.ledger import verify_chain
        from cog4_gates.pipeline import run_cog4_pipeline

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        decision_path = state.resolve_artifact(state.manifest["artifacts"]["eligibility_decision"]["path"])
        workspace = state.resolve_artifact(state.manifest["artifacts"]["workspace"]["path"])
        graph_db = state.resolve_artifact(state.manifest["artifacts"]["code_graph_db"]["path"])
        if not workspace.is_dir() or not graph_db.is_file():
            raise RunContractError("Cog 4 prerequisite workspace or graph artifact is missing.")
        rel_files = arguments.get("rel_files")
        if rel_files is not None:
            if not isinstance(rel_files, list) or any(not isinstance(item, str) for item in rel_files):
                raise RunContractError("rel_files must be an array of workspace-relative strings.")
            safe_files: list[str] = []
            for item in rel_files:
                raw = item.replace("\\", "/")
                parts = Path(raw).parts
                if not raw or Path(raw).is_absolute() or ".." in parts or "\\" in item:
                    raise RunContractError(f"Changed file path is not a safe workspace-relative path: {item!r}")
                target = (workspace / raw).resolve()
                try:
                    target.relative_to(workspace.resolve())
                except ValueError as exc:
                    raise RunContractError(f"Changed file path escapes the workspace: {item!r}") from exc
                if target.is_symlink() or (target.exists() and not target.is_file()):
                    raise RunContractError(f"Changed file must be a regular file: {item!r}")
                safe_files.append(Path(raw).as_posix())
            rel_files = sorted(set(safe_files))

        output_dir = run_dir / "cog4"
        output_dir.mkdir(parents=True, exist_ok=True)
        db_path = output_dir / "gates.db"
        summary_path = output_dir / "cog4_summary.json"
        graph_stubs = state.resolve_artifact(state.manifest["artifacts"]["stubs_dir"]["path"])
        args = {
            "use_psalm": bool(arguments.get("run_psalm", False)),
            "use_opengrep": bool(arguments.get("run_opengrep", False)),
            "use_phpstan": bool(arguments.get("run_phpstan", False)),
            "use_php_worker": bool(arguments.get("run_php_worker", False)),
            "use_builtin": bool(arguments.get("use_builtin", True)),
            "use_cpg": bool(arguments.get("use_cpg", True)),
            "opengrep_full_sweep": bool(arguments.get("opengrep_full_sweep", False)),
            "use_echograph": bool(arguments.get("use_echograph", arguments.get("run_echograph", False))),
        }

        def run_gates():
            result = run_cog4_pipeline(
                db_path=db_path,
                workspace=workspace,
                eligibility_path=decision_path,
                graph_db_path=graph_db,
                stubs_dir=graph_stubs,
                use_psalm=args["use_psalm"],
                use_opengrep=args["use_opengrep"],
                use_phpstan=args["use_phpstan"],
                use_php_worker=args["use_php_worker"],
                use_builtin=args["use_builtin"],
                use_cpg=args["use_cpg"],
                use_echograph=args["use_echograph"],
                echograph_lab_base_url=arguments.get("echograph_lab_base_url"),
                echograph_lab_events_path=arguments.get("echograph_lab_events_path"),
                echograph_lab_ledger_path=arguments.get("echograph_lab_ledger_path"),
                rel_files=rel_files,
                opengrep_full_sweep=args["opengrep_full_sweep"],
                upstream_fingerprint=str(state.manifest.get("cache_provenance", {}).get("cog3_fingerprint", "")),
                raw_artifact_run_id=state.run_id,
            )
            summary_path.write_text(json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
            connection = sqlite3.connect(str(db_path))
            try:
                verification = verify_chain(connection)
            finally:
                connection.close()
            return result, verification

        def gate_status(value):
            result, verification = value
            requested = {
                "builtin": args["use_builtin"],
                "cpg": args["use_cpg"],
                "psalm": args["use_psalm"],
                "opengrep": args["use_opengrep"],
                "phpstan": args["use_phpstan"],
                "php_worker": args["use_php_worker"],
            }
            complete = {"completed", "completed_with_witnesses", "completed_no_witnesses"}
            if not verification.ok or any(
                status not in (complete if name == "phpstan" else {"completed"})
                for name, status in result.engine_statuses.items()
                if requested.get(name, False)
            ):
                return "incomplete"
            return "succeeded"

        result, verification = execute_stage_operation(
            state,
            stage,
            run_gates,
            required_artifacts=("workspace_manifest", "workspace", "eligibility_decision", "code_graph_db", "stubs_dir"),
            artifacts=lambda value: {
                "cog4_db": (db_path, "sqlite_gate_database"),
                "cog4_summary": (summary_path, "cog4_stage_summary"),
                **{
                    f"{name}_raw_sarif": (Path(report["path"]), "raw_analyzer_sarif")
                    for name, report in value[0].raw_analyzer_reports.items()
                },
            },
            coverage=lambda value: {
                "mode": value[0].coverage_mode,
                "engines": value[0].engine_statuses,
                "details": value[0].coverage_details,
                "candidates": value[0].total_candidates,
                "cache_invalidated": value[0].cache_invalidated,
                "cache_invalidation_reason": value[0].cache_invalidation_reason,
            },
            warnings=lambda value: list(value[0].warnings),
            status=gate_status,
        )
        state.update_metadata(
            versions={
                "external_tools": result.external_tool_versions,
                "cog4_receipt_schema": result.receipt_schema_version,
            },
            coverage={
                "status": "complete" if state.manifest["stages"][stage]["status"] == "succeeded" else "incomplete",
                "mode": result.coverage_mode,
                "details": result.coverage_details,
            },
            cache_provenance={
                "cog4_fingerprint": result.cache_fingerprint,
                "cog4_invalidated": result.cache_invalidated,
                "cog4_invalidation_reason": result.cache_invalidation_reason,
                "cog4_fingerprint_components": result.cache_fingerprint_components,
            },
            receipt_chain={
                "status": verification.status,
                "verified": verification.ok,
                "schema_version": result.receipt_schema_version,
                "components": {
                    "cog4_gates": {
                        "status": verification.status,
                        "length": verification.length,
                        "schema_version": result.receipt_schema_version,
                    }
                },
            },
        )
        summary = result
        return _operation_payload(
            state,
            stage,
            {
                "candidate_count": summary.total_candidates,
                "killed_count": summary.killed_count,
                "open_count": summary.open_count,
                "receipt_chain": {"verified": verification.ok, "status": verification.status},
                "receipt_schema_version": summary.receipt_schema_version,
            },
            evidence=list(summary.witness_evidence),
        )

    if stage == "cog5":
        from cog5_agent.contracts import (
            DEFAULT_PLUGIN_TOKEN_BUDGET,
            MAX_CONTEXT_LINES,
            MAX_PLUGIN_TOKEN_BUDGET,
            TokenBudgetTracker,
        )
        from cog5_agent.db import connect_db, init_db, verify_receipt_chain
        from cog6_export.dedupe import DedupeChecker
        from cog5_agent.pattern_adapter import DeterministicMockAdapter
        from cog5_agent.loop import Cog5Loop, write_survivors
        from cog5_agent.primitives import Cog5Primitives
        from cog5_agent.real_adapter import RealTriageAdapter

        triage_mode = str(arguments.get("triage_mode", "real"))
        if triage_mode not in {"mock", "real"}:
            raise RunContractError("triage_mode must be 'mock' or 'real'.")
        max_tokens = _bounded_integer_argument(
            arguments,
            "max_tokens",
            DEFAULT_PLUGIN_TOKEN_BUDGET,
            1,
            MAX_PLUGIN_TOKEN_BUDGET,
        )
        context_lines = _bounded_integer_argument(
            arguments, "context_lines", 12, 0, MAX_CONTEXT_LINES
        )

        state.manifest["execution"]["triage_mode"] = triage_mode
        state.manifest["execution"].setdefault("launcher", str(arguments.get("launcher") or (state.manifest["execution"].get("launcher") or "stage_api")))
        state.write()
        manifest = _read_manifest_artifact(state, "workspace_manifest")
        eligibility = _read_manifest_artifact(state, "eligibility_decision")
        workspace = state.resolve_artifact(state.manifest["artifacts"]["workspace"]["path"])
        cog4_db = state.resolve_artifact(state.manifest["artifacts"]["cog4_db"]["path"])
        graph_db = state.resolve_artifact(state.manifest["artifacts"]["code_graph_db"]["path"])
        output_dir = run_dir / "cog5"
        output_dir.mkdir(parents=True, exist_ok=True)
        db_path = output_dir / "agent.db"
        survivors_path = output_dir / "survivors_raw.jsonl"
        review_path = output_dir / "review_queue.jsonl"
        summary_path = output_dir / "cog5_summary.json"

        def run_triage():
            bridged = bridge_cog4_open_paths_to_cog5_db(
                cog4_db_path=cog4_db,
                cog5_db_path=db_path,
                plugin_slug=str(manifest.get("slug", "unknown-plugin")),
                plugin_version=str(manifest.get("version", "0.0.0")),
                source_hash=str(manifest.get("zip_sha256") or state.manifest["plugin"].get("source_sha256", "")),
                cog3_db_path=graph_db,
            )
            connection = connect_db(str(db_path))
            try:
                init_db(connection)
                tracker = TokenBudgetTracker(max_tokens=max_tokens)
                primitives = Cog5Primitives(
                    conn=connection,
                    workspace_dir=str(workspace),
                    budget_tracker=tracker,
                    dry_run=False,
                )
                if triage_mode == "real":
                    adapter = RealTriageAdapter(
                        eligibility=eligibility,
                        dedupe_checker=DedupeChecker.from_caches(
                            wordfence_cache=str(arguments["wordfence_cache"]) if arguments.get("wordfence_cache") else None,
                            osv_cache=str(arguments["osv_cache"]) if arguments.get("osv_cache") else None,
                            github_cache=str(arguments["github_cache"]) if arguments.get("github_cache") else None,
                        ),
                        plugin_slug=str(manifest.get("slug", "unknown-plugin")),
                        plugin_version=str(manifest.get("version", "0.0.0")),
                        require_eligibility=True,
                        require_dedupe=True,
                    )
                else:
                    _log.warning(
                        "TRIAGE MODE MOCK IN EFFECT (stage API): pattern matching only — "
                        "reachability NOT evaluated; survivors are MOCK_UNVERIFIED "
                        "review-only rows, never findings. Use triage_mode='real'.")
                    adapter = DeterministicMockAdapter()
                triage = Cog5Loop(
                    primitives=primitives,
                    adapter=adapter,
                    context_lines=context_lines,
                ).run()
                # Report §1: stamp + split mock rows out of verified survivors.
                _fp = str(arguments.get("config_fingerprint") or arguments.get("run_id") or "")
                triage.survivor_records = stamp_survivor_provenance(
                    triage.survivor_records, triage_mode=triage_mode,
                    config_fingerprint=_fp, engine_set=list(arguments.get("engine_set") or []))
                try:
                    _root = arguments.get("out_dir") or arguments.get("output_dir")
                    if _root:
                        _k, _r, _i = _apply_cog7_dynamic_feedback(triage.survivor_records, Path(str(_root)))
                        triage.survivor_records = _k
                        triage.review_records.extend(_r)
                except Exception:
                    pass
                _verified, _mock = split_mock_survivors(triage.survivor_records)
                triage.survivor_records = _verified
                triage.survivors_count = len(_verified)
                for _m in _mock:
                    triage.review_records.append({
                        "path_id": str(_m.get("path_id") or ""), "disposition": "MOCK_UNVERIFIED",
                        "reasons": ["mock triage: reachability not evaluated; not a finding (report §1)"],
                        "file_path": str(_m.get("file_path") or ""), "sink_symbol": str(_m.get("sink_symbol") or ""),
                        "entry_point": str(_m.get("entry_point") or ""),
                    })
                triage.review_count = len(triage.review_records)
                (output_dir / "survivors.mock.jsonl").write_text(
                    "".join(json.dumps(x, sort_keys=True) + "\n" for x in _mock), encoding="utf-8")
                write_survivors(survivors_path, triage.survivor_records)
                review_path.write_text(
                    "".join(json.dumps(item, sort_keys=True) + "\n" for item in triage.review_records),
                    encoding="utf-8",
                )
                chain_ok, chain_length, chain_tip = verify_receipt_chain(connection)
                summary = triage.to_summary_dict()
                summary.update(
                    bridged_open_paths=bridged,
                    receipt_chain_verified=chain_ok,
                    receipt_chain_length=chain_length,
                    receipt_chain_tip=chain_tip,
                )
                summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                return {"result": triage, "summary": summary, "chain_ok": chain_ok, "chain_length": chain_length}
            finally:
                connection.close()

        result = execute_stage_operation(
            state,
            stage,
            run_triage,
            required_artifacts=("workspace_manifest", "workspace", "eligibility_decision", "cog4_db", "code_graph_db"),
            artifacts=lambda value: {
                "cog5_db": (db_path, "sqlite_triage_database"),
                "survivors_raw_jsonl": (survivors_path, "survivor_records"),
                "review_queue_jsonl": (review_path, "review_queue"),
                "cog5_summary": (summary_path, "cog5_stage_summary"),
            },
            coverage=lambda value: {
                "paths_bridged": value["summary"]["bridged_open_paths"],
                "paths_processed": value["result"].paths_inspected,
                "survivors": value["result"].survivors_count,
                "disproved": value["result"].disproved_count,
                "review": value["result"].review_count,
                "errors": value["result"].errors_count,
                "receipt_chain_verified": value["chain_ok"],
            },
            warnings=lambda value: (
                [f"Cog 5 reported {value['result'].errors_count} candidate-processing error(s)."]
                if value["result"].errors_count else []
            ),
            status=lambda value: "succeeded" if value["chain_ok"] and not value["result"].errors_count else "incomplete",
        )
        state.update_metadata(
            receipt_chain={
                "status": "VERIFY_OK" if result["chain_ok"] else "CHAIN_ERROR",
                "verified": result["chain_ok"],
                "components": {
                    **state.manifest.get("receipt_chain", {}).get("components", {}),
                    "cog5_agent": {"verified": result["chain_ok"], "length": result["chain_length"]},
                },
            }
        )
        return _operation_payload(
            state,
            stage,
            result["summary"],
            evidence=result["result"].review_records,
        )

    if stage == "cog6":
        from cog6_export.dedupe import DedupeVerdict
        from cog6_export.__main__ import run_pipeline as run_cog6_pipeline

        manifest = _read_manifest_artifact(state, "workspace_manifest")
        eligibility = _read_manifest_artifact(state, "eligibility_decision")
        survivors_ref = state.manifest["artifacts"].get("survivors_raw_jsonl")
        if not survivors_ref:
            raise RunContractError("Cog 6 requires the survivors_raw_jsonl artifact.")
        survivors_source = state.resolve_artifact(str(survivors_ref["path"]))
        survivor_records: list[dict[str, Any]] = []
        for line in survivors_source.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                if isinstance(record, dict):
                    survivor_records.append(record)
        output_dir = run_dir / "cog6"
        output_dir.mkdir(parents=True, exist_ok=True)
        adapted_manifest_path = output_dir / "manifest_for_cog6.json"
        adapted_eligibility_path = output_dir / "eligibility_for_cog6.json"
        adapted_survivors_path = output_dir / "survivors.jsonl"
        adapted_manifest_path.write_text(
            json.dumps(adapt_manifest_for_cog6(manifest), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        adapted_eligibility_path.write_text(
            json.dumps(adapt_eligibility_for_cog6(eligibility, as_of=arguments.get("as_of")), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        adapted_survivors = adapt_survivors_for_cog6(survivor_records, manifest)
        adapted_survivors_path.write_text(
            "".join(json.dumps(item, sort_keys=True) + "\n" for item in adapted_survivors),
            encoding="utf-8",
        )
        cog4_summary = _read_manifest_artifact(state, "cog4_summary")
        raw_reports = cog4_summary.get("raw_analyzer_reports", {})
        cog6_summary_path = output_dir / "dedupe_summary.json"

        def export_findings():
            return run_cog6_pipeline(
                survivors_path=adapted_survivors_path,
                eligibility_path=adapted_eligibility_path,
                manifest_path=adapted_manifest_path,
                out_dir=output_dir,
                offline=True,
                state_db=output_dir / "workflow.db",
                wordfence_cache=str(arguments["wordfence_cache"]) if arguments.get("wordfence_cache") else None,
                osv_cache=str(arguments["osv_cache"]) if arguments.get("osv_cache") else None,
                github_cache=str(arguments["github_cache"]) if arguments.get("github_cache") else None,
                scaffold_lab_packs=bool(arguments.get("scaffold_lab_packs", False)),
                raw_analyzer_reports=raw_reports if isinstance(raw_reports, dict) else None,
                raw_analyzer_root=run_dir,
            )

        def cog6_artifacts(summary):
            artifacts: dict[str, tuple[Path, str]] = {
                "manifest_for_cog6": (adapted_manifest_path, "cog6_manifest"),
                "eligibility_for_cog6": (adapted_eligibility_path, "cog6_eligibility"),
                "survivors_for_cog6": (adapted_survivors_path, "cog6_survivors"),
            }
            for name, path, artifact_type in (
                ("sarif", summary.get("sarif_path"), "sarif_2_1_0"),
                ("remediation_jsonl", summary.get("remediation_jsonl_path"), "remediation_records"),
                ("workflow_db", summary.get("state_db_path"), "sqlite_workflow_database"),
                ("dedupe_summary", str(cog6_summary_path), "dedupe_summary"),
                ("raw_analyzer_manifest", summary.get("raw_analyzer_manifest_path"), "raw_analyzer_manifest"),
            ):
                if path and Path(str(path)).is_file():
                    artifacts[name] = (Path(str(path)), artifact_type)
            for index, packet_path in enumerate(summary.get("packets_written", [])):
                if Path(str(packet_path)).is_file():
                    artifacts[f"packet_{index + 1}"] = (Path(str(packet_path)), "disclosure_packet_draft")
            raw_bundle = summary.get("raw_analyzer_reports", {})
            if isinstance(raw_bundle, dict):
                for name, reference in raw_bundle.items():
                    relative = reference.get("path") if isinstance(reference, dict) else None
                    if relative:
                        path = output_dir / str(relative)
                        if path.is_file():
                            artifacts[f"{name}_raw_sarif_bundle"] = (path, "raw_analyzer_sarif")
            return artifacts

        def cog6_status(summary):
            unknown_count = sum(
                1
                for item in summary.get("items", [])
                if isinstance(item, dict)
                and item.get("dedupe", {}).get("verdict") == DedupeVerdict.UNKNOWN.value
            )
            return "incomplete" if unknown_count or summary.get("raw_analyzer_warnings") else "succeeded"

        summary = execute_stage_operation(
            state,
            stage,
            export_findings,
            required_artifacts=("workspace_manifest", "eligibility_decision", "survivors_raw_jsonl", "cog4_summary"),
            artifacts=cog6_artifacts,
            coverage=lambda item: {
                "findings": item.get("findings_count", 0),
                "dedupe_unknown": sum(
                    1 for entry in item.get("items", [])
                    if isinstance(entry, dict) and entry.get("dedupe", {}).get("verdict") == DedupeVerdict.UNKNOWN.value
                ),
                "auto_submitted": bool(item.get("auto_submitted", False)),
            },
            warnings=lambda item: list(item.get("raw_analyzer_warnings", [])),
            status=cog6_status,
        )
        state.set_status("incomplete" if state.manifest["stages"][stage]["status"] == "incomplete" else "completed")
        _receipt_path = _emit_single_stage_receipt(state, run_dir)
        payload = _operation_payload(
            state,
            stage,
            {
                "findings": summary.get("findings_count", 0),
                "dedupe_items": len(summary.get("items", [])),
                "auto_submitted": bool(summary.get("auto_submitted", False)),
                "run_receipt": str(_receipt_path),
            },
        )
        payload["run_receipt"] = str(_receipt_path)
        return payload

    raise RunContractError(f"Stage operation is not implemented: {stage}")



