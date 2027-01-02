"""Customizable scan mode presets for the wp-audit-harness pipeline.

Provides three categories of scans:

1. **Full scan** -- all cogs, all engines, all optional tools, every class.
2. **Quick scan** -- cogs 1-4 only, builtin scanner, high-impact classes, fast.
3. **Component scans** -- targeted at WordPress plugin components that
   commonly contain bugs (REST API, AJAX handlers, shortcodes, file ops,
   database layer, auth, XSS, deserialization).

Each mode overrides engine selection, eligible vulnerability classes,
hook-type focus, token budget, and context lines.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ScanModeConfig:
    """Immutable configuration for a single scan mode."""

    name: str
    description: str
    stop_after: str = "cog6"
    run_psalm: bool = False
    run_opengrep: bool = False
    run_phpstan: bool = False
    run_php_worker: bool = False
    run_echograph: bool = False
    use_builtin: bool = True
    use_cpg: bool = True
    wordfence_decjan_mode: bool = False
    # Cog3 content_hash incremental re-indexing: safe to enable broadly —
    # a fingerprint mismatch (eligibility/identity change) forces full
    # reindex inside Cog3Indexer.run(), so stale-graph risk is nil.
    incremental: bool = True
    eligible_classes: tuple[str, ...] | None = None
    hook_types: tuple[str, ...] | None = None
    focus_components: tuple[str, ...] | None = None
    max_tokens: int = 20000
    context_lines: int = 12
    # WP_AUDIT_* feature flags this mode enables (set as env vars before the
    # pipeline runs -- see wp_audit_harness/__main__.py apply_env_flags).
    env_flags: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Component -> vulnerability class mappings
# ---------------------------------------------------------------------------
# These are the Cog 4 class_ids that each WordPress plugin component is most
# likely to contain. Used by component-specific scans to narrow the audit.
COMPONENT_CLASSES: dict[str, tuple[str, ...]] = {
    "rest-api": (
        "broken_access_control",
        "auth_bypass",
        "missing_auth",
        "ssrf",
        "sqli",
        "xss",
        "stored_xss",
        "reflected_xss",
    ),
    "ajax": (
        "broken_access_control",
        "auth_bypass",
        "missing_auth",
        "csrf",
        "sqli",
        "xss",
        "stored_xss",
        "file_upload",
        "file_delete",
        "arbitrary_options_update",
        "priv_esc",
    ),
    "shortcode": (
        "xss",
        "stored_xss",
        "reflected_xss",
        "dom_xss",
        "broken_access_control",
        "missing_auth",
    ),
    "file-ops": (
        "arbitrary_file_upload",
        "arbitrary_file_read",
        "arbitrary_file_deletion",
        "lfi",
        "path_traversal",
        "rce",
        "command_injection",
    ),
    "database": (
        "sqli",
        "sql_injection",
        "broken_access_control",
        "auth_bypass",
    ),
    "auth": (
        "auth_bypass",
        "priv_esc",
        "privilege_escalation",
        "missing_auth",
        "broken_access_control",
        "auth_session",
    ),
    "xss": (
        "xss",
        "stored_xss",
        "reflected_xss",
        "dom_xss",
        "broken_access_control",
        "missing_auth",
    ),
    "deserialization": (
        "unserialize",
        "object_injection",
        "php_object_injection",
        "rce",
        "command_injection",
    ),
}

# ---------------------------------------------------------------------------
# Component -> hook type mappings
# ---------------------------------------------------------------------------
# Maps each component to the Cog 3 hook types it registers. Used to filter
# entry points during component-specific scans.
COMPONENT_HOOKS: dict[str, tuple[str, ...]] = {
    "rest-api": ("rest",),
    "ajax": ("ajax", "ajax_nopriv", "admin_post", "admin_post_nopriv"),
    "shortcode": ("shortcode",),
    "file-ops": (),
    "database": (),
    "auth": (),
    "xss": (),
    "deserialization": (),
}

# All component names, for CLI help text.
ALL_COMPONENTS: tuple[str, ...] = tuple(COMPONENT_CLASSES.keys())

# ---------------------------------------------------------------------------
# Scan mode presets
# ---------------------------------------------------------------------------

SCAN_MODES: dict[str, ScanModeConfig] = {}

SCAN_MODES["full"] = ScanModeConfig(
    name="full",
    description=(
        "Complete audit: all six cogs, builtin + CPG + PHP worker + EchoGraph "
        "engines, Psalm / Opengrep / PHPStan optional tools, every vulnerability "
        "class, full token budget. Best for thorough audits."
    ),
    stop_after="cog6",
    run_psalm=True,
    run_opengrep=True,
    run_phpstan=True,
    run_php_worker=True,
    run_echograph=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=None,
    hook_types=None,
    focus_components=None,
    max_tokens=100000,
    context_lines=20,
)

SCAN_MODES["quick"] = ScanModeConfig(
    name="quick",
    description=(
        "Fast triage: cogs 1-4 only, builtin scanner only, high-impact "
        "classes (RCE, file upload/read/deletion, SQLi, auth bypass, priv "
        "escalation), no optional tools. Best for rapid screening."
    ),
    stop_after="cog4",
    run_psalm=False,
    run_opengrep=False,
    run_phpstan=False,
    run_php_worker=False,
    use_builtin=True,
    use_cpg=False,
    wordfence_decjan_mode=False,
    incremental=False,
    eligible_classes=(
        "rce",
        "arbitrary_file_upload",
        "arbitrary_file_read",
        "arbitrary_file_deletion",
        "sqli",
        "auth_bypass",
        "priv_esc",
    ),
    hook_types=None,
    focus_components=None,
    max_tokens=5000,
    context_lines=8,
)

SCAN_MODES["rest-api"] = ScanModeConfig(
    name="rest-api",
    description=(
        "Target REST API endpoints: register_rest_route, permission "
        "callbacks, auth bypass, SSRF, SQLi, and XSS in REST handlers."
    ),
    stop_after="cog5",
    run_psalm=False,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["rest-api"],
    hook_types=COMPONENT_HOOKS["rest-api"],
    focus_components=("rest-api",),
    max_tokens=30000,
    context_lines=16,
)

SCAN_MODES["ajax"] = ScanModeConfig(
    name="ajax",
    description=(
        "Target AJAX handlers: wp_ajax_*, admin_post_*, nonce checks, "
        "capability checks, file ops, and options updates in AJAX."
    ),
    stop_after="cog5",
    run_psalm=False,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["ajax"],
    hook_types=COMPONENT_HOOKS["ajax"],
    focus_components=("ajax",),
    max_tokens=30000,
    context_lines=16,
)

SCAN_MODES["shortcode"] = ScanModeConfig(
    name="shortcode",
    description=(
        "Target shortcode handlers: add_shortcode, output escaping, "
        "auth checks, stored/reflected/dom XSS in shortcodes."
    ),
    stop_after="cog5",
    run_psalm=False,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["shortcode"],
    hook_types=COMPONENT_HOOKS["shortcode"],
    focus_components=("shortcode",),
    max_tokens=20000,
    context_lines=12,
)

SCAN_MODES["file-ops"] = ScanModeConfig(
    name="file-ops",
    description=(
        "Target file operations: upload, read, deletion, LFI, path "
        "traversal, RCE via file functions. Includes Psalm taint analysis."
    ),
    stop_after="cog5",
    run_psalm=True,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["file-ops"],
    hook_types=COMPONENT_HOOKS["file-ops"],
    focus_components=("file-ops",),
    max_tokens=40000,
    context_lines=16,
)

SCAN_MODES["database"] = ScanModeConfig(
    name="database",
    description=(
        "Target the database layer: $wpdb queries, SQL injection, "
        "unprepared statements, auth bypass via DB. Includes Psalm and "
        "PHPStan type diagnostics."
    ),
    stop_after="cog5",
    run_psalm=True,
    run_opengrep=True,
    run_phpstan=True,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["database"],
    hook_types=COMPONENT_HOOKS["database"],
    focus_components=("database",),
    max_tokens=40000,
    context_lines=16,
)

SCAN_MODES["auth"] = ScanModeConfig(
    name="auth",
    description=(
        "Target authentication/authorization: capability checks, auth "
        "bypass, privilege escalation, missing auth, session issues."
    ),
    stop_after="cog5",
    run_psalm=False,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["auth"],
    hook_types=COMPONENT_HOOKS["auth"],
    focus_components=("auth",),
    max_tokens=30000,
    context_lines=14,
)

SCAN_MODES["xss"] = ScanModeConfig(
    name="xss",
    description=(
        "Target cross-site scripting: echo/print output, escaping, "
        "stored/reflected/dom XSS. Includes Psalm taint analysis."
    ),
    stop_after="cog5",
    run_psalm=True,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["xss"],
    hook_types=COMPONENT_HOOKS["xss"],
    focus_components=("xss",),
    max_tokens=30000,
    context_lines=14,
)

SCAN_MODES["decjan"] = ScanModeConfig(
    name="decjan",
    description=(
        "Wordfence Dec 15 - Jan 15 high-threat window scope: only the seven "
        "accepted classes (RCE, arbitrary file upload/read/deletion, "
        "arbitrary options update, auth bypass to admin, priv esc to admin), "
        "unauth/Subscriber/Customer roles, 1,000+ active installs. G0 "
        "auto-kills every other class (fail-closed)."
    ),
    stop_after="cog6",
    run_psalm=False,
    run_opengrep=True,
    run_phpstan=False,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=True,
    eligible_classes=(
        "rce",
        "arbitrary_file_upload",
        "arbitrary_file_read",
        "arbitrary_file_deletion",
        "arbitrary_options_update",
        "auth_bypass",
        "priv_esc",
    ),
    hook_types=None,
    focus_components=None,
    max_tokens=50000,
    context_lines=16,
)

SCAN_MODES["deserialization"] = ScanModeConfig(
    name="deserialization",
    description=(
        "Target PHP deserialization: unserialize, object injection, "
        "gadget chains, RCE. Includes Psalm, Opengrep, and PHPStan."
    ),
    stop_after="cog5",
    run_psalm=True,
    run_opengrep=True,
    run_phpstan=True,
    run_php_worker=True,
    use_builtin=True,
    use_cpg=True,
    wordfence_decjan_mode=False,
    eligible_classes=COMPONENT_CLASSES["deserialization"],
    hook_types=COMPONENT_HOOKS["deserialization"],
    focus_components=("deserialization",),
    max_tokens=50000,
    context_lines=20,
)


# ---------------------------------------------------------------------------
# Env-flag surface (the ~26 FLAG_ENV modules + pipeline feature_flags)
# ---------------------------------------------------------------------------

# Every WP_AUDIT_* feature flag the analysis reads, grouped by cog. These are
# reachable without raw env via --enable-env-flag / scan modes (see __main__).
# Registry completeness is enforced by tests/test_env_flag_registry.py:
# every WP_AUDIT_* literal in the Python sources must appear here.
KNOWN_ENV_FLAGS: dict[str, tuple[str, ...]] = {
    "harness": (
        # runtime/lab wiring and operator knobs (not analysis features)
        "WP_AUDIT_ALLOWED_ROOTS",
        "WP_AUDIT_ADMIN_PASSWORD",
        "WP_AUDIT_DB_IMAGE",
        "WP_AUDIT_DB_PASSWORD",
        "WP_AUDIT_DB_ROOT_PASSWORD",
        "WP_AUDIT_LAB_NETWORK",
        "WP_AUDIT_LAB_SCRIPT",
        "WP_AUDIT_PHP_INI",
        "WP_AUDIT_PLUGIN_DIR",
        "WP_AUDIT_PLUGIN_FILE",
        "WP_AUDIT_PLUGIN_SLUG",
        "WP_AUDIT_REGISTRY_URL",
        "WP_AUDIT_RUNTIME_LAB_ENABLED",
        "WP_AUDIT_ECHOSPIDER_LAB",
        "WP_AUDIT_LOCAL_LAB_ENABLED",
        "WP_AUDIT_URL",
        "WP_AUDIT_WORDPRESS_IMAGE",
        "WP_AUDIT_MAX_PAGES",
    ),
    "cog3": (
        "WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE",
        "WP_AUDIT_AST_CACHE_DIR",
        "WP_AUDIT_ACTOR_LATTICE_REGISTRATION_SOLVER",
        "WP_AUDIT_HOOK_MEDIATED_SUMMARIES",
        "WP_AUDIT_SECOND_ORDER_STATE_FLOW",
    ),
    "cog4": (
        "WP_AUDIT_SSRF_GATE",
        "WP_AUDIT_PRIVILEGE_CROSSING",
        "WP_AUDIT_GUARD_DOMINANCE_PROVER",
        "WP_AUDIT_ACTIVE_LEARNING_TRIAGE_SLICE",
        "WP_AUDIT_NONCE_EXPOSURE_GRAPH",
        "WP_AUDIT_MASS_ASSIGNMENT_KEY_CONTROL",
        "WP_AUDIT_SANITIZER_CONTEXT_VALUE_DOMAIN",
        "WP_AUDIT_UPLOAD_EXECUTABILITY_PATH_MODEL",
        "WP_AUDIT_SQL_QUERY_CONTEXT_SOLVER",
        "WP_AUDIT_TYPE_JUGGLING_ORACLE",
        "WP_AUDIT_TEMPLATE_ENGINE",
        "WP_AUDIT_TAINT_MAP_TRIE",
        "WP_AUDIT_DYNAMIC_RESOLVER",
        "WP_AUDIT_GUARD_NARROWING",
        "WP_AUDIT_ESCAPING_STATE",
        "WP_AUDIT_ARTIFACT_LEDGER",
        "WP_AUDIT_ECOSYSTEM_FEED",
        "WP_AUDIT_DUCKDB",
        "WP_AUDIT_DUCKDB_PARQUET",
        "WP_AUDIT_MOTHERDUCK",
        "WP_AUDIT_COLLECTION_SMOKE",
    ),
    "cog5": (
        "WP_AUDIT_CHAIN_SYNTHESIZER",
        "WP_AUDIT_CLOSURE_COMPLETENESS_SOLVER",
        "WP_AUDIT_SIBLING_ASYMMETRY",
        "WP_AUDIT_PATCH_VARIANT_MINER",
    ),
    "pipeline": (
        "WP_AUDIT_SCANNER_BRIDGE",
        "WP_AUDIT_ECHOSPIDER",
        "WP_AUDIT_DOCKER_BIN",
        "WP_AUDIT_ECHOSPIDER_BIN",
        "WP_AUDIT_ECHOSPIDER_CONTAINER",
        "WP_AUDIT_ECHOSPIDER_DB_CONTAINER",
        "WP_AUDIT_TRACE_FILE",
        "WP_AUDIT_TRACE_PLUGIN",
    ),
}
ALL_ENV_FLAGS: tuple[str, ...] = tuple(
    flag for flags in KNOWN_ENV_FLAGS.values() for flag in flags
)

def apply_env_flags(flags: Any = None, *, environ: dict | None = None) -> dict[str, str]:
    """Set WP_AUDIT_* flags in environ (default os.environ); return {flag: prior-or-''}."""
    import os as _os
    env = _os.environ if environ is None else environ
    prior: dict[str, str] = {}
    for flag in (flags or ()):
        flag = str(flag).strip()
        if not flag:
            continue
        prior[flag] = env.get(flag, "")
        env[flag] = "1"
    return prior

def get_scan_mode(mode_name: str) -> ScanModeConfig:
    """Return the scan mode config for ``mode_name``, defaulting to ``full``."""
    return SCAN_MODES.get(mode_name, SCAN_MODES["full"])


def list_scan_modes() -> dict[str, str]:
    """Return ``{mode_name: description}`` for all available scan modes."""
    return {name: config.description for name, config in SCAN_MODES.items()}


def scan_mode_choices() -> tuple[str, ...]:
    """Return all valid scan mode names as a tuple (for CLI choices)."""
    return tuple(sorted(SCAN_MODES.keys()))
