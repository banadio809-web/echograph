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
from cog5_agent.dedupe import DedupeChecker
from cog5_agent.llm import DeterministicMockAdapter
from cog5_agent.real_adapter import RealTriageAdapter, normalize_vuln_class
from cog5_agent.loop import Cog5Loop, write_survivors
from cog5_agent.primitives import Cog5Primitives
from cog6_export.__main__ import run_pipeline as run_cog6_pipeline
from .stage_api import RunEvidence, execute_stage_operation, hash_path
from .storage_ports import StorageContext, resolve_wpharness_home
from .storage_adr import uuidv7_str
from .observability import tracer_from_env

STAGES = ("cog1", "cog2", "cog3", "cog4", "cog5", "cog6")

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
    "FILE_WRITE": "CWE-73",
    "OPEN_REDIRECT": "CWE-601",
    "SESSION_FIXATION": "CWE-384",
    "AUTH_BYPASS": "CWE-287",
    "DOM_XSS": "CWE-79",
    "ARBITRARY_FILE_WRITE": "CWE-73",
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
    "FILE_WRITE": "missing_output_escaping",
    "OPEN_REDIRECT": "missing_redirect_target_validation",
    "SESSION_FIXATION": "missing_session_regeneration",
    "AUTH_BYPASS": "missing_authentication_check",
    "IDOR": "missing_capability_check",
    "DOM_XSS": "missing_output_escaping",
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
    "arbitrary_file_write": "FILE_WRITE",
    "file_write": "FILE_WRITE",
    "open_redirect": "OPEN_REDIRECT",
    "session_fixation": "SESSION_FIXATION",
    "auth_bypass": "AUTH_BYPASS",
    "authentication_bypass": "AUTH_BYPASS",
    "code_injection": "RCE",
    "remote_code_execution": "RCE",
    "php_object_injection": "OBJECT_INJECTION",
    "missing_authorization": "MISSING_AUTH",
    "idor": "IDOR",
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
    triage_mode: str = "mock"
    mvdp_index: Path | None = None
    own_bounty: bool = False
    program_policy: Path | None = None
    stop_after: str = "cog6"
    # Latest-version checker (Cog 1): None derives from offline (online
    # checks, offline does not). Explicit True/False always wins.
    check_latest_version: bool | None = None
    latest_version_timeout: int = 15
    max_tokens: int = DEFAULT_PLUGIN_TOKEN_BUDGET
    context_lines: int = 12
    as_of: str | None = None
    run_psalm: bool = False
    run_opengrep: bool = False
    run_phpstan: bool = False
    # Default ON (audit P0-4): php_worker is the only default-available
    # engine for ssrf/open_redirect/unserialize/arbitrary_file_write.
    # Pure PHP tokenizer, dependency-light; set False to disable.
    run_php_worker: bool = True
    # None = derive from scan_mode preset (full/component modes enable
    # Cog3 content_hash incremental indexing; quick does not). Explicit
    # True/False always wins.
    incremental: bool | None = None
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
    # Optional fast-scanner (Go/PHP utility) bridge. Disabled by default.
    scanner_binary: Path | None = None
    scanner_manifest: Path | None = None
    scanner_findings: Path | None = None
    scanner_lab_results: Path | None = None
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
    # Cog4 gates.db whose OPEN candidate_paths also feed the EchoSpider
    # join (audit P0-2). None = Go findings only (previous behaviour).
    echospider_cog4_db: Path | None = None
    echospider_path: str = "/"
    echospider_budget_ms: int = 60000
    # Local (non-Docker) WordPress lab root for EchoSpider: enables
    # filesystem snapshot/restore + local activation when set.
    echospider_wp_root: Path | None = None
    # Unified conditional flow: quick scanner first (Cog1 -> scanner
    # bridge), then each later stage runs only when the previous one
    # produced work: Cog5 only with bridged candidates, Cog6 only with
    # survivors, EchoSpider only with OPEN Cog4/scanner candidates.
    # Stages with no input are recorded as SKIPPED_* in the summary.
    unified: bool = False

    def __post_init__(self) -> None:
        # Scan-mode preset wiring (audit P0-3): when scan_mode was given
        # directly to PipelineConfig (not only via CLI/MCP), derive engine
        # flags + class/hook/component focus from the preset. Explicit
        # constructor values always win over the preset.
        if self.scan_mode:
            from .scan_modes import get_scan_mode

            try:
                _preset = get_scan_mode(self.scan_mode)
            except Exception:
                _preset = None
            if _preset is not None:
                if not self.run_psalm and _preset.run_psalm:
                    object.__setattr__(self, "run_psalm", True)
                if not self.run_opengrep and _preset.run_opengrep:
                    object.__setattr__(self, "run_opengrep", True)
                if not self.run_phpstan and _preset.run_phpstan:
                    object.__setattr__(self, "run_phpstan", True)
                if not self.run_php_worker and _preset.run_php_worker:
                    object.__setattr__(self, "run_php_worker", True)
                if self.eligible_classes is None and _preset.eligible_classes is not None:
                    object.__setattr__(self, "eligible_classes", _preset.eligible_classes)
                if self.hook_types is None and _preset.hook_types is not None:
                    object.__setattr__(self, "hook_types", _preset.hook_types)
                if self.focus_components is None and _preset.focus_components is not None:
                    object.__setattr__(self, "focus_components", _preset.focus_components)
                # Incremental Cog3 indexing (content_hash skip): derived
                # from preset unless explicitly set on the config.
                if self.incremental is None:
                    object.__setattr__(self, "incremental", bool(getattr(_preset, "incremental", False)))
        if self.incremental is None:
            object.__setattr__(self, "incremental", False)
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
    triage_mode: str = "mock"
    stop_after: str = "cog6"
    auto_submitted: bool = False
    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    counts: dict[str, Any] = field(default_factory=dict)
    receipt_chain: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    run_id: str = ""
    run_manifest_path: str = ""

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


def _canonical_fingerprint(canonical_file: str, line: int, sink_symbol: str, cog5_vuln_class: str) -> str:
    """One cross-engine dedupe key (audit P1-8).

    (canonical_file, line, normalized_sink, cog5_vuln_class). Builtin uses
    sha256(class|file|line|snippet), CPG uses (file,line,class,snippet),
    the Go scanner bridge uses its own _id — without this key the same
    bug was triaged twice (or, before the scanner feed existed, never
    merged at all).
    """
    sink = re.sub(r"\s+", " ", str(sink_symbol or "").strip().lower())
    sink = sink.split("(")[0].strip()
    cleaned = str(canonical_file or "").replace("\\", "/").lstrip("./")
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    canon_file = "/".join(parts)
    return hashlib.sha256(
        f"{canon_file}|{int(line or 0)}|{sink}|{str(cog5_vuln_class or '').lower()}".encode("utf-8")
    ).hexdigest()[:24]


# PHP scanner category (RuleEngine emit titles) -> Cog 4 class_id.
_SCANNER_CATEGORY_TO_COG4 = {
    "sql injection": "sql_injection",
    "sqli": "sql_injection",
    "stored xss": "stored_xss",
    "reflected xss": "reflected_xss",
    "dom xss": "dom_xss",
    "xss": "xss",
    "cross-site scripting": "xss",
    "broken access control": "broken_access_control",
    "missing authorization": "broken_access_control",
    "auth bypass": "auth_bypass",
    "authentication bypass": "auth_bypass",
    "arbitrary file upload": "arbitrary_file_upload",
    "file upload": "arbitrary_file_upload",
    "arbitrary file write": "arbitrary_file_write",
    "file write": "arbitrary_file_write",
    "arbitrary file read": "arbitrary_file_read",
    "path traversal": "path_traversal",
    "local file inclusion": "local_file_inclusion",
    "lfi": "local_file_inclusion",
    "arbitrary file deletion": "arbitrary_file_deletion",
    "file deletion": "arbitrary_file_deletion",
    "php object injection": "object_injection",
    "object injection": "object_injection",
    "unserialize": "unserialize",
    "deserialization": "deserialization",
    "remote code execution": "rce",
    "code execution": "rce",
    "code injection": "code_injection",
    "command injection": "command_injection",
    "ssrf": "ssrf",
    "server-side request forgery": "ssrf",
    "open redirect": "open_redirect",
    "csrf": "csrf",
    "privilege escalation": "privilege_escalation",
    "info disclosure": "info_disclosure",
    "information disclosure": "info_disclosure",
    "session fixation": "session_fixation",
    "arbitrary options update": "arbitrary_options_update",
    "options update": "arbitrary_options_update",
}


def _scanner_category_to_cog4(category: str) -> str:
    low = str(category or "").strip().lower()
    if low in _SCANNER_CATEGORY_TO_COG4:
        return _SCANNER_CATEGORY_TO_COG4[low]
    # Already a Cog 4 class spelling (sql_injection, stored_xss, ...).
    norm = low.replace(" ", "_").replace("-", "_")
    if norm in _COG4_CLASS_TO_COG5_CLASS or norm in {
        "sql_injection", "sqli", "xss", "stored_xss", "reflected_xss", "dom_xss",
        "arbitrary_file_write", "arbitrary_file_read", "arbitrary_file_upload",
        "arbitrary_file_deletion", "broken_access_control", "auth_bypass",
        "object_injection", "unserialize", "deserialization", "ssrf",
        "open_redirect", "csrf", "privilege_escalation", "priv_esc",
        "info_disclosure", "session_fixation", "arbitrary_options_update",
        "command_injection", "code_injection", "local_file_inclusion",
        "path_traversal", "missing_auth", "idor",
    }:
        return norm
    return "unknown"


def bridge_scanner_candidates_to_cog5_db(
    *,
    cog5_db_path: Path,
    cog5_conn: Any = None,
    candidates_path: Path | None = None,
    candidates: list[dict[str, Any]] | None = None,
    plugin_slug: str,
    plugin_version: str,
    source_hash: str,
) -> dict[str, int]:
    """Ingest Go/PHP scanner candidates into the Cog 5 DB (audit P0-1/P1-8).

    Previously scanner candidates stopped at cog7/scanner_candidates.jsonl
    artifacts and never reached Cog5 triage or Cog6 export. Now each is
    inserted as an OPEN candidate_path with origin=scanner, deduped by
    canonical fingerprint against Cog4-bridged rows (evidence merged on
    collision instead of double-triage). Candidates stay signals — Cog5
    reachability/eligibility still decides survivors.

    Accepts either an open connection (pipeline path) or a db path.
    Returns {inserted, merged, skipped}.
    """
    own_conn = cog5_conn is None
    conn = connect_db(str(cog5_db_path)) if own_conn else cog5_conn
    counts = {"inserted": 0, "merged": 0, "skipped": 0}
    try:
        init_cog5_db(conn)
        if candidates is None:
            candidates = []
            if candidates_path is not None and Path(candidates_path).is_file():
                for line in Path(candidates_path).read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        counts["skipped"] += 1
                        continue
                    if isinstance(rec, dict):
                        candidates.append(rec)
        # Existing fingerprints for merge-on-collision.
        existing: dict[str, tuple[str, dict[str, Any]]] = {}
        for r in conn.execute(
            "SELECT path_id, annotations_json FROM candidate_paths WHERE status = 'OPEN'"
        ).fetchall():
            try:
                ann = json.loads(r[1] or "{}")
            except (json.JSONDecodeError, TypeError):
                ann = {}
            fp = ann.get("_canonical_fingerprint")
            if fp:
                existing[str(fp)] = (str(r[0]), ann)

        for cand in candidates:
            if not isinstance(cand, dict):
                counts["skipped"] += 1
                continue
            category = str(cand.get("scanner_category") or cand.get("vuln_class_hint") or "")
            cog4_class = _scanner_category_to_cog4(category)
            cog5_class = normalize_vuln_class(
                _COG4_CLASS_TO_COG5_CLASS.get(cog4_class, cog4_class)
            )
            if cog5_class == "unknown":
                counts["skipped"] += 1
                continue
            sink = cand.get("sink") or {}
            sink_symbol = str(sink.get("target") or sink.get("name") or "sink")
            sink_file = str(sink.get("site") or sink.get("file") or cand.get("source", {}).get("path") or "")
            # Scanner findings carry no line; fall back to entry line, else 1.
            sink_line = int(sink.get("line") or 0)
            if sink_line <= 0:
                entry = cand.get("entrypoint") or {}
                sink_line = int(entry.get("line") or 0) or 1
            entry = cand.get("entrypoint") or {}
            entry_id = str(entry.get("id") or entry.get("hook") or "")
            actor = str(cand.get("actor") or "unknown").lower()
            auth_context = {
                "anonymous": "unauthenticated", "unauth": "unauthenticated",
                "unauthenticated": "unauthenticated", "nopriv": "unauthenticated",
                "subscriber": "subscriber", "customer": "subscriber",
                "contributor": "contributor", "author": "author",
                "editor": "editor", "shop_manager": "shop_manager",
                "admin": "administrator", "administrator": "administrator",
            }.get(actor, "subscriber" if actor not in {"unknown", ""} else "unknown")
            if entry.get("nopriv"):
                auth_context = "unauthenticated"
            fp = _canonical_fingerprint(sink_file, sink_line, sink_symbol, cog5_class)
            refs = [str(x) for x in (cand.get("evidence_refs") or [])]
            if fp in existing:
                path_id, ann = existing[fp]
                merged_refs = list(dict.fromkeys(list(ann.get("evidence_refs") or []) + refs))
                ann["evidence_refs"] = merged_refs
                ann.setdefault("origins", []).append("go_scanner") if "go_scanner" not in (ann.get("origins") or []) else None
                ann["scanner_candidate_id"] = cand.get("candidate_id")
                conn.execute(
                    "UPDATE candidate_paths SET annotations_json = ? WHERE path_id = ?",
                    (json.dumps(ann), path_id),
                )
                counts["merged"] += 1
                continue
            path_id = "p_" + hashlib.sha256(
                f"scanner:{cand.get('candidate_id')}:{fp}".encode("utf-8")
            ).hexdigest()[:12]
            annotations: dict[str, Any] = {
                "origin": "go_scanner",
                "origins": ["go_scanner"],
                "scanner_candidate_id": cand.get("candidate_id"),
                "scanner_category": cand.get("scanner_category") or category,
                "cog4_class": cog4_class,
                "evidence_refs": refs,
                "_canonical_fingerprint": fp,
                "hook": entry_id,
                "entry_kind": str(entry.get("kind") or ""),
                "raw_kind": str(entry.get("raw_kind") or ""),
                "nopriv": bool(entry.get("nopriv")),
                "scanner_cvss": cand.get("scanner_cvss"),
                "scanner_severity": cand.get("scanner_severity"),
                "scanner_bounty_tier": cand.get("scanner_bounty_tier"),
                "scanner_privilege_rank": cand.get("scanner_privilege_rank"),
                "scanner_active_installs": cand.get("scanner_active_installs"),
                "scanner_taint_sources": cand.get("scanner_taint_sources") or [],
                "scanner_title": cand.get("scanner_title") or "",
                "sanitizers_observed": cand.get("sanitizers_observed") or [],
                "guards_observed": cand.get("guards_observed") or [],
                "source_kind": (cand.get("source") or {}).get("kind", ""),
            }
            pc = entry.get("permission_callback_name") or ""
            if pc:
                annotations["permission_callback"] = pc
            rank = 0.5
            if auth_context == "unauthenticated":
                rank = 0.85
            elif isinstance(cand.get("scanner_cvss"), (int, float)) and cand["scanner_cvss"] >= 7.0:
                rank = 0.7
            cur = conn.execute(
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
                    str(cand.get("plugin_slug") or plugin_slug),
                    str(cand.get("plugin_version") or plugin_version),
                    entry_id or sink_symbol,
                    sink_file,
                    sink_line,
                    json.dumps(cand.get("static_path") or []),
                    sink_symbol,
                    sink_file,
                    sink_line,
                    cog5_class,
                    auth_context,
                    rank,
                    source_hash,
                    json.dumps(annotations),
                ),
            )
            if cur.rowcount == 1:
                counts["inserted"] += 1
                existing[fp] = (path_id, annotations)
            else:
                counts["skipped"] += 1
        conn.commit()
        return counts
    finally:
        if own_conn:
            conn.close()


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
            # Preserve stored/reflected/dom distinction (audit P0-6) and
            # seed the canonical fingerprint for scanner dedupe (P1-8).
            _cog5_class_for_fp = normalize_vuln_class(
                _COG4_CLASS_TO_COG5_CLASS.get(raw_class, raw_class or "unknown")
            )
            annotations["_canonical_fingerprint"] = _canonical_fingerprint(
                str(canonical_file), line_num, str(sink_node or ""), _cog5_class_for_fp
            )
            annotations["evidence_refs"] = [f"cog4:{orig_id}"]
            if raw_class in {"stored_xss", "reflected_xss", "dom_xss"}:
                annotations["xss_kind"] = raw_class.removesuffix("_xss")
            elif raw_class == "xss":
                annotations["xss_kind"] = "unspecified"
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
    seen_sink_keys: dict[tuple[Any, ...], int] = {}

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
        # Intra-plugin duplicate elimination: the batch had 110 groups of
        # identical (file, line, type) survivors costing dedupe load and
        # inflating findings. Key on the normalized vulnerability type
        # (not raw sink string, which differed across duplicates) and
        # keep the strongest record per sink.
        norm_vuln = str(rec.get("vulnerability_type") or vuln_class).upper()
        dedupe_key = (file_path, line_start, norm_vuln)
        _strength = (
            len([c for c in citations if isinstance(c, dict) and c.get("verbatim")]),
            len(code_slice),
            len(rationale),
        )
        if dedupe_key in seen_sink_keys:
            _prev_idx = seen_sink_keys[dedupe_key]
            if _strength > adapted_list[_prev_idx]["_dedupe_strength"]:
                adapted_list[_prev_idx]["_superseded"] = True
                seen_sink_keys[dedupe_key] = len(adapted_list)
            else:
                continue
        else:
            _prev_idx = len(adapted_list)
            seen_sink_keys[dedupe_key] = _prev_idx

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
                "auth_context": str(rec.get("auth_context") or "Unauthenticated"),
                "cwe_candidate": cwe,
                "code_slice": code_slice,
                "vulnerability_type": str(rec.get("vulnerability_type") or vuln_class),
                "reachability_rationale": rationale,
                "impact_summary": str(
                    rec.get("impact_summary")
                    or f"Static audit flagged {vuln_class} candidate at {file_path}:{line_start} requiring maintainer review."
                ),
                "keywords": list(rec.get("keywords") or [vuln_class.lower(), str(rec.get("sink_symbol", ""))]),
                "_dedupe_strength": _strength,
                "_superseded": False,
            }
        )

    # Drop superseded duplicates and the bookkeeping keys; keep strongest.
    out: list[dict[str, Any]] = []
    for _item in adapted_list:
        if _item.pop("_superseded", False):
            continue
        _item.pop("_dedupe_strength", None)
        out.append(_item)
    return out


def _should_run(stage: str, stop_after: str) -> bool:
    return STAGES.index(stage) <= STAGES.index(stop_after)


DUPE_DEDUPE_VERDICTS = frozenset({"DEDUPE_PUBLIC_ISSUE", "DEDUPE_INCOMPLETE_PATCH_TAIL"})


def echospider_gate(candidates_total: int, dupe_candidate_ids: set[str]) -> dict[str, Any]:
    total = int(candidates_total or 0)
    dupes = len(dupe_candidate_ids or set())
    live = max(0, total - dupes)
    if total <= 0:
        return {"action": "skip", "reason": "SKIPPED_NO_CANDIDATES", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}
    if live <= 0:
        return {"action": "skip", "reason": "SKIPPED_ALL_CANDIDATES_DUPE", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}
    return {"action": "run", "reason": "candidates present", "candidates_total": total, "candidates_live": live, "dupe_count": dupes}


def _dedupe_dupe_candidate_ids(checker, queries):
    dupe_ids = set()
    counts = {"CLEAR": 0, "DUPLICATE": 0, "UNKNOWN": 0}
    for cand_id, query in queries:
        try:
            verdict = checker.check(query)
            status = str(getattr(verdict, "status", "UNKNOWN") or "UNKNOWN").upper()
        except Exception as exc:
            _log.warning("pre-spider dedupe check failed for %s: %s", cand_id, exc)
            status = "UNKNOWN"
        if status not in counts:
            status = "UNKNOWN"
        counts[status] += 1
        if status == "DUPLICATE":
            dupe_ids.add(str(cand_id))
    return dupe_ids, counts


def _echospider_enabled(config) -> bool:
    import os
    return bool(config.echospider_enable) or os.environ.get("WP_AUDIT_ECHOSPIDER", "").strip().lower() in {"1", "true", "yes", "on"}


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")




def run_pipeline(config: PipelineConfig) -> PipelineSummary:
    """Execute an audit with one canonical storage context for its full lifecycle."""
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
    cog4_db_path: Path | None = None,
    candidate_count: int | None = None,
    dupe_candidate_ids: set[str] | None = None,
) -> None:
    """Conditional EchoSpider: crawl only with live (non-dupe) candidates."""
    if not _echospider_enabled(config):
        return
    if candidate_count is not None:
        verdict = echospider_gate(int(candidate_count), set(dupe_candidate_ids or set()))
        if verdict["action"] == "skip":
            summary.stages["echospider"] = {"status": "SKIPPED", "reason": verdict["reason"], "candidates_total": verdict["candidates_total"], "candidates_live": verdict["candidates_live"], "candidates_dupe": verdict["dupe_count"]}
            summary.counts["echospider_status"] = "SKIPPED"
            summary.counts["echospider_skipped_reason"] = verdict["reason"]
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
        cog4_db_path=cog4_db_path if cog4_db_path is not None else config.echospider_cog4_db,
        wp_root=config.echospider_wp_root,
        exclude_candidate_ids=frozenset(dupe_candidate_ids or set()),
    )
    _lock_fh = None
    if config.echospider_wp_root is not None:
        from cog7_seven.local_lab import LocalWordPressLab

        _lab = LocalWordPressLab(Path(config.echospider_wp_root))
        cfg.state_snapshot = _lab.snapshot
        cfg.state_restore = _lab.restore
        # Single shared lab: serialize crawls across worker processes.
        # A worker that cannot get the lock records SKIPPED instead of
        # corrupting the lab mid-crawl.
        import time as _time
        _lock_path = Path(config.echospider_wp_root).parent / ".echospider.lock"
        _lock_path.parent.mkdir(parents=True, exist_ok=True)
        _lock_fh = open(_lock_path, "a+")
        _deadline = _time.time() + 1800
        _got = False
        try:
            import msvcrt as _msvcrt
            while _time.time() < _deadline:
                try:
                    _msvcrt.locking(_lock_fh.fileno(), _msvcrt.LK_NBLCK, 1)
                    _got = True
                    break
                except OSError:
                    _time.sleep(2)
        except Exception:
            _got = True
        if not _got:
            summary.stages["echospider"] = {"status": "SKIPPED", "reason": "SKIPPED_LAB_BUSY"}
            summary.counts["echospider_status"] = "SKIPPED"
            summary.counts["echospider_skipped_reason"] = "SKIPPED_LAB_BUSY"
            try:
                _lock_fh.close()
            except Exception:
                pass
            return
    if config.echospider_daemon is not None:
        cfg.daemon_path = config.echospider_daemon
    if config.echospider_worker is not None:
        cfg.worker_path = config.echospider_worker
    try:
        result = run_echospider_pipeline(cfg)
    finally:
        if _lock_fh is not None:
            try:
                import msvcrt as _msvcrt2
                _lock_fh.seek(0)
                _msvcrt2.locking(_lock_fh.fileno(), _msvcrt2.LK_UNLCK, 1)
            except Exception:
                pass
            try:
                _lock_fh.close()
            except Exception:
                pass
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
    # Default-wire the bundled Go orchestrator when the operator enabled
    # the bridge but supplied no binary/manifest: previously the batch
    # passed --scanner-bridge alone, so the stage skipped on every one
    # of 150 plugins ('no findings input', counters all zero). The
    # orchestrator writes findings.ndjson beside itself via -manifest;
    # we run it against the staged plugin dir when available.
    _binary = config.scanner_binary
    _manifest = config.scanner_manifest
    if findings_path is None and _binary is None:
        _bundled = Path(__file__).resolve().parent.parent / "tools" / "wp-audit-utility" / "bin" / "orchestrator.exe"
        if _bundled.is_file():
            _binary = _bundled
    if findings_path is None and _manifest is None:
        # Orchestrator consumes a JSONL manifest {slug, version, zip_path|dir};
        # synthesize a one-plugin manifest from this run's source.
        _src = config.plugin_zip or config.plugin_dir
        if _src is not None:
            _manifest = cog7_out / "scanner_manifest.jsonl"
            _manifest.write_text(json.dumps({
                "slug": Path(str(_src)).stem,
                "version": "",
                "zip_path": str(_src) if config.plugin_zip else "",
                "dir": str(_src) if config.plugin_dir else "",
            }) + "\n", encoding="utf-8")
    if findings_path is None and _binary is not None and _manifest is not None:
        findings_path = cog7_out / "scanner_findings.ndjson"
        proc = run_scanner_binary(_binary, _manifest, findings_path)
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
        graph, obligation_records, closure = close_from_lab_results(lab, specs, bindings)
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
        "skip_parked", "run_id", "wpharness_home", "triage_adapter",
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
    status = "PARKED" if decision == "PARK" else "COMPLETED" if run_status == "completed" else "INCOMPLETE"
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
    summary = PipelineSummary(
        offline=config.offline,
        triage_mode=config.triage_mode,
        stop_after=config.stop_after,
    )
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
                # metadata_override carries the batch-resolved WP.org
                # version (metadata["version"]); pass it as the checker
                # override so offline batch runs still get a verdict.
                check_latest_version=config.check_latest_version,
                latest_version_override=(
                    str(config.metadata_override.get("version"))
                    if config.metadata_override and config.metadata_override.get("version")
                    else None
                ),
                latest_version_timeout=config.latest_version_timeout,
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
    _latest_check = intake_result.latest_version_check or manifest.get("latest_version_check") or {}
    summary.stages["cog1"] = {
        "status": "OK",
        "workspace_path": str(intake_result.workspace_path),
        "manifest_path": str(intake_result.manifest_path),
        "included_php_files": included_php_count,
        "excluded_paths": excluded_count,
        "latest_version_check": _latest_check,
        "tested_version_is_latest": (
            True if _latest_check.get("status") == "current" else False if _latest_check.get("status") in {"outdated", "ahead"} else None
        ),
    }
    summary.counts["files_ingested"] = included_php_count
    summary.counts["files_excluded"] = excluded_count
    summary.counts["vendor_hashes"] = len(manifest.get("vendor_hashes", []))
    summary.counts["latest_version_status"] = _latest_check.get("status")
    summary.counts["latest_version"] = _latest_check.get("latest_version")
    summary.counts["tested_version_is_latest"] = summary.stages["cog1"]["tested_version_is_latest"]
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

    wire_optional_evidence(
        out_dir=out_dir,
        workspace=intake_result.workspace_path,
        summary=summary,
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

    # EchoSpider runs later (after Cog4, conditionally) joining this run's OPEN candidates.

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

    # Scan-mode wiring (audit P0-3): intersect Cog 2's eligible classes
    # with the preset's eligible_classes (when a component/full mode was
    # selected) so downstream Cog4/Cog5 see the narrowed set. Written to
    # the same decision file Cog4 reads; never widens beyond Cog 2.
    if config.eligible_classes:
        _cog2_eligible = [str(x) for x in (decision_payload.get("eligible_classes") or [])]
        _preset = [str(x) for x in config.eligible_classes]
        if _cog2_eligible:
            _intersected = [c for c in _cog2_eligible if c in _preset]
            if _intersected != _cog2_eligible:
                decision_payload["eligible_classes"] = _intersected
                decision_payload["scan_mode_intersected_classes"] = _intersected
                decision_payload["scan_mode_preset_classes"] = _preset
                decision_path.write_text(
                    json.dumps(decision_payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            summary.counts["scan_mode_eligible_classes"] = decision_payload.get(
                "eligible_classes", _cog2_eligible
            )
        elif _preset:
            # Cog 2 listed none (parked) — do not resurrect classes; just record.
            summary.counts["scan_mode_preset_classes"] = _preset
    if config.hook_types:
        summary.counts["hook_types_requested"] = list(config.hook_types)
    if config.focus_components:
        summary.counts["focus_components"] = list(config.focus_components)

    summary.stages["cog2"] = {
        "status": "OK",
        "decision": decision_payload.get("decision"),
        "policy_version": decision_payload.get("policy_version"),
        "mvdp_status": decision_payload.get("mvdp_status"),
        "install_risk_flag": decision_payload.get("install_risk_flag"),
    }
    summary.counts["eligibility_verdict"] = decision_payload.get("decision")
    summary.artifacts["eligibility_decision"] = str(decision_path)

    if config.unified and decision_payload.get("decision") == "PARK":
        # Unified flow: PARK is a submission-routing verdict only. Analysis
        # continues (Cog3/Cog4/spider/Cog5/Cog6) so candidates are still
        # produced as signals; downstream stages skip only on no-work.
        summary.stages["cog2"]["analysis_continues_despite_park"] = True
        summary.counts["park_analysis_continues"] = True
        # If Cog2 granted no classes (fail-closed cache/installs), do not
        # let that starve analysis: downstream stages use their full class
        # set and record verdicts as candidate signals. Submission/packets
        # remain gated by Cog6 dedupe + Phase B eligibility.
        if not decision_payload.get("eligible_classes"):
            summary.counts["unified_park_classes_bypassed_for_analysis"] = True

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
    )
    def run_cog3_operation():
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
            [f"Cog 3 PHP bridge is {result.bridge_status}; Python fallback or partial parsing was used."]
            if result.bridge_status in {"incomplete", "unavailable"}
            else []
        ),
        status=lambda result: (
            "incomplete" if result.bridge_status in {"incomplete", "unavailable"} else "succeeded"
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
    summary.stages["cog3"] = {
        "status": "INCOMPLETE" if index_res.bridge_status in {"incomplete", "unavailable"} else "OK",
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
            use_builtin=True,
            rel_files=incremental_rel_files,
            opengrep_full_sweep=config.opengrep_full_sweep,
            upstream_fingerprint=index_res.cache_fingerprint,
            raw_artifact_run_id=run_state.run_id,
            wordfence_decjan_mode=wordfence_decjan_mode,
            scan_mode=getattr(config, 'scan_mode', None),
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
            "cpg": True,
        }
        complete_witness_statuses = {"completed", "completed_with_witnesses", "completed_no_witnesses"}
        incomplete_engine = any(
            state not in (complete_witness_statuses if name == "phpstan" else {"completed"})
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
    summary.counts["graph_paths"] = cog4_summary.total_candidates
    summary.counts["killed_paths"] = cog4_summary.killed_count
    summary.counts["open_paths_after_cog4"] = cog4_summary.open_count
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

    # Conditional EchoSpider gate: after Cog4, only OPEN non-dupe candidates crawl.
    _echo_candidate_total = int(cog4_summary.open_count or 0) + int(summary.counts.get("scanner_candidates", 0) or 0)
    if _echospider_enabled(config):
        dupe_ids = set()
        dupe_counts = {"CLEAR": 0, "DUPLICATE": 0, "UNKNOWN": 0}
        if _echo_candidate_total > 0 and (config.wordfence_cache or config.osv_cache or config.github_cache):
            from cog5_agent.dedupe import DedupeChecker as _PreDedupeChecker, DedupeQuery as _PreDedupeQuery
            _checker = _PreDedupeChecker.from_caches(wordfence_cache=str(config.wordfence_cache) if config.wordfence_cache else None, osv_cache=str(config.osv_cache) if config.osv_cache else None, github_cache=str(config.github_cache) if config.github_cache else None)
            _queries = []
            try:
                _c4 = sqlite3.connect(str(cog4_db_path)); _c4.row_factory = sqlite3.Row
                try:
                    _open_rows = [dict(r) for r in _c4.execute("SELECT id, class_id FROM candidate_paths WHERE status = 'OPEN'").fetchall()]
                finally:
                    _c4.close()
            except sqlite3.Error:
                _open_rows = []
            for _r in _open_rows:
                _queries.append((str(_r["id"]), _PreDedupeQuery(slug=intake_result.slug, version=intake_result.version, vuln_class=str(_r.get("class_id") or ""))))
            _sc_path = out_dir / "cog7" / "scanner_candidates.jsonl"
            if _sc_path.is_file():
                try:
                    for _line in _sc_path.read_text(encoding="utf-8").splitlines():
                        if _line.strip():
                            _cand = json.loads(_line)
                            _queries.append((str(_cand.get("candidate_id") or _cand.get("id") or ""), _PreDedupeQuery(slug=intake_result.slug, version=intake_result.version, vuln_class=str(_cand.get("vuln_class_hint") or _cand.get("class_id") or _cand.get("vuln_class") or ""))))
                except (OSError, json.JSONDecodeError):
                    pass
            dupe_ids, dupe_counts = _dedupe_dupe_candidate_ids(_checker, _queries)
        summary.counts["pre_echospider_dedupe_total"] = _echo_candidate_total
        summary.counts["pre_echospider_dedupe_dupe"] = len(dupe_ids)
        summary.counts["pre_echospider_dedupe_verdicts"] = dupe_counts
        if dupe_ids:
            summary.counts["echospider_excluded_dupe_ids"] = sorted(dupe_ids)
        _run_echospider(config, out_dir, summary, intake_result.slug, intake_result.version, config.plugin_zip, cog4_db_path=cog4_db_path, candidate_count=_echo_candidate_total, dupe_candidate_ids=dupe_ids)
    elif config.unified and _echo_candidate_total <= 0:
        summary.stages["echospider"] = {"status": "SKIPPED", "reason": "SKIPPED_NO_CANDIDATES"}
        summary.counts["echospider_status"] = "SKIPPED"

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
    # Scanner feed (audit P0-1): Go/PHP scanner-only candidates now enter
    # Cog5 triage with canonical-fingerprint dedupe against Cog4 rows.
    scanner_feed_counts = {"inserted": 0, "merged": 0, "skipped": 0}
    _scanner_candidates_path = out_dir / "cog7" / "scanner_candidates.jsonl"
    if _scanner_candidates_path.is_file():
        _feed_conn = connect_db(str(cog5_db_path))
        try:
            scanner_feed_counts = bridge_scanner_candidates_to_cog5_db(
                cog5_db_path=cog5_db_path,
                cog5_conn=_feed_conn,
                candidates_path=_scanner_candidates_path,
                plugin_slug=intake_result.slug,
                plugin_version=intake_result.version,
                source_hash=str(storage.artifact_sha256 or manifest.get("zip_sha256", "")),
            )
        finally:
            _feed_conn.close()
    summary.counts["scanner_feed_inserted"] = scanner_feed_counts["inserted"]
    summary.counts["scanner_feed_merged"] = scanner_feed_counts["merged"]
    summary.counts["scanner_feed_skipped"] = scanner_feed_counts["skipped"]
    bridged_count += scanner_feed_counts["inserted"]
    if config.unified and bridged_count <= 0:
        summary.stages["cog5"] = {"status": "SKIPPED", "reason": "SKIPPED_NO_CANDIDATES", "bridged_open_paths": 0, "paths_processed": 0, "survivors_count": 0, "disproved_count": 0, "review_count": 0, "errors_count": 0, "tokens_used": 0, "retries_used": 0, "receipt_chain_tip": ""}
        summary.counts["survivor_verdicts"] = 0
        summary.counts["kill_verdicts"] = 0
        summary.counts["review_parked"] = 0
        summary.counts["tokens_used"] = 0
        summary.stages["cog6"] = {"status": "SKIPPED", "reason": "SKIPPED_NO_SURVIVORS"}
        summary.counts["findings"] = 0
        summary.counts["survivors"] = 0
        _empty = cog5_out / "survivors_raw.jsonl"; _empty.write_text("", encoding="utf-8")
        _review = cog5_out / "review_queue.jsonl"; _review.write_text("", encoding="utf-8")
        summary.artifacts["cog5_db"] = str(cog5_db_path)
        summary.artifacts["survivors_raw_jsonl"] = str(_empty)
        summary.artifacts["review_queue_jsonl"] = str(_review)
        run_state.finish_stage("cog5", status="skipped")
        _finalize_summary(summary, out_dir)
        return summary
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
            adapter = DeterministicMockAdapter()
        loop = Cog5Loop(
            primitives=primitives,
            adapter=adapter,
            context_lines=config.context_lines,
            graph_port=graph_port,
        )
        cog5_result = loop.run()
        write_survivors(raw_survivors_path, cog5_result.survivor_records)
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
    summary.counts["survivor_verdicts"] = cog5_result.survivors_count
    summary.counts["kill_verdicts"] = cog5_result.disproved_count
    summary.counts["review_parked"] = cog5_result.review_count
    summary.counts["tokens_used"] = cog5_result.tokens_used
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
    if config.unified and not adapted_survivors:
        summary.stages["cog6"] = {"status": "SKIPPED", "reason": "SKIPPED_NO_SURVIVORS", "findings_count": 0, "dedupe_verdicts": {}, "packets_written_count": 0, "auto_submitted": False}
        summary.counts["dedupe_verdicts"] = {}
        summary.counts["packets_written"] = 0
        summary.counts["findings"] = 0
        summary.counts["survivors"] = 0
        summary.artifacts["survivors_jsonl"] = str(adapted_survivors_path)
        run_state.finish_stage("cog6", status="skipped")
        _finalize_summary(summary, out_dir)
        return summary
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
    for item in cog6_summary.get("items", []):
        if isinstance(item, dict):
            verdict = str(item.get("dedupe", {}).get("verdict", "UNKNOWN"))
            dedupe_verdicts[verdict] = dedupe_verdicts.get(verdict, 0) + 1

    packets_written = list(cog6_summary.get("packets_written", []))
    summary.stages["cog6"] = {
        "status": "INCOMPLETE" if dedupe_verdicts.get("DEDUPE_UNKNOWN", 0) else "OK",
        "findings_count": cog6_summary.get("findings_count", 0),
        "dedupe_verdicts": dedupe_verdicts,
        "packets_written_count": len(packets_written),
        "auto_submitted": bool(cog6_summary.get("auto_submitted", False)),
    }
    summary.counts["dedupe_verdicts"] = dedupe_verdicts
    summary.counts["packets_written"] = len(packets_written)
    summary.counts["findings"] = int(cog6_summary.get("findings_count", 0) or 0)
    summary.counts["survivors"] = len(cog5_result.survivor_records)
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
    )
    _finalize_summary(summary, out_dir)
    return summary


def _finalize_summary(summary: PipelineSummary, out_dir: Path) -> None:
    manifest_path = out_dir / "run_manifest.json"
    if manifest_path.is_file():
        run_state = RunEvidence.load(out_dir, verify_hashes=False)
        run_state.skip_pending_stages(
            f"Pipeline ended at or before {summary.stop_after}; no later stage was executed."
        )
        stage_statuses = [record["status"] for record in run_state.manifest["stages"].values()]
        if "failed" in stage_statuses:
            final_status = "failed"
        elif all(status in {"succeeded", "skipped"} for status in stage_statuses):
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
