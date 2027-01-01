"""Pipeline configuration dataclasses and triage-mode helpers (S5).

Verbatim extraction from pipeline.py: TRIAGE_MODES/MOCK_TRIAGE_WARNING,
validate_triage_mode/warn_if_mock_triage, PipelineConfig, PipelineSummary.
pipeline.py re-exports these names so public imports are unchanged.
No behaviour change.
"""
from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cog5_agent.contracts import (
    DEFAULT_PLUGIN_TOKEN_BUDGET,
    MAX_CONTEXT_LINES,
    MAX_PLUGIN_TOKEN_BUDGET,
)


_log = logging.getLogger(__name__)

TRIAGE_MODES = frozenset({"mock", "adapter", "real"})
TRIAGE_MODES_SORTED = tuple(sorted(TRIAGE_MODES))
MOCK_TRIAGE_WARNING = (
    "TRIAGE MODE MOCK IN EFFECT: Cog 5 triage results are mocked "
    "(pattern matching only); verdicts must not be treated as real security "
    "conclusions and packets are suitable only for testing harness/pipeline "
    "behaviour. Reachability is NOT evaluated; survivors are MOCK_UNVERIFIED "
    "review-only rows, never findings. Use triage_mode='real' for "
    "reachability-backed triage."
)


def validate_triage_mode(triage_mode: Any) -> str:
    """Single authoritative triage-mode validation for every entry point."""
    mode = triage_mode if isinstance(triage_mode, str) else str(triage_mode)
    if mode not in TRIAGE_MODES:
        raise ValueError(
            f"Unsupported triage mode: {triage_mode!r}; valid choices are "
            f"{', '.join(repr(m) for m in TRIAGE_MODES_SORTED)} (mock, adapter, real)."
        )
    return mode


def warn_if_mock_triage(triage_mode: Any, *, surface: str = "pipeline") -> dict[str, Any]:
    """Emit the shared loud mock warning; return a structured marker."""
    mode = validate_triage_mode(triage_mode)
    if mode != "mock":
        return {"triage_mode": mode, "mock_warning": None}
    _log.warning("%s [surface=%s]", MOCK_TRIAGE_WARNING, surface)
    return {"triage_mode": mode, "mock_warning": MOCK_TRIAGE_WARNING}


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
    # None = derive from scan-mode preset (see __post_init__); explicit
    # True/False always wins over the preset.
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
    # Latest-version checker (Cog 1): None derives from offline (online
    # checks, offline does not). Explicit True/False always wins.
    check_latest_version: bool | None = None
    latest_version_timeout: int = 15
    # Optional EchoSpider browser exploration streamline. Disabled by default.
    echospider_enable: bool = False
    # Cog7 dynamic feedback into Cog5 survivors (opt-in extension; core
    # pipeline ends at Cog6 and does NOT act on this flag. External
    # consumers check this flag and call
    # cog7_seven.pipeline_integration.apply_cog7_dynamic_feedback directly).
    cog7_dynamic_feedback: bool = False
    echospider_wp_root: Path | None = None
    unified: bool = False
    echospider_base_url: str = "http://localhost:8089"
    echospider_accounts: Path | None = None
    echospider_daemon: Path | None = None
    echospider_worker: Path | None = None
    echospider_roles: tuple[str, ...] = ("anonymous", "subscriber", "administrator")
    echospider_container: str | None = None  # None -> cog7_seven.resolver (env/default)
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
        validate_triage_mode(self.triage_mode)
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
        # Scan-mode preset: incremental=None derives from the preset
        # (full/component modes on, quick off); no scan_mode -> False.
        # Explicit True/False always wins over the preset.
        if self.incremental is None:
            derived = False
            if self.scan_mode:
                from .scan_modes import get_scan_mode

                try:
                    derived = bool(get_scan_mode(self.scan_mode).incremental)
                except Exception:
                    derived = False
            object.__setattr__(self, "incremental", derived)


@dataclass
class PipelineSummary:
    """Structured run summary emitted as pipeline_summary.json."""

    schema_version: str = "1.0.0"
    generated_at: str = field(default_factory=_utc_now_iso)
    plugin_slug: str = ""
    plugin_version: str = ""
    offline: bool = True
    triage_mode: str = "real"
    mock_warning: str | None = None
    triage_mode_fallback_reason: str | None = None
    contracts_digest: str = ""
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
    entry_stage: str = "cog1"
    receipt_chain: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)
    run_id: str = ""
    run_manifest_path: str = ""
    launcher: str = "pipeline"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
