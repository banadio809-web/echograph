"""Zero-dependency Model Context Protocol (MCP) server over stdio.

Connects any MCP-compatible AI client (Claude Desktop, Cursor, Cline, VS Code,
Gemini CLI, etc.) directly to wp-audit-harness's defensive static-analysis
pipeline using JSON-RPC 2.0 newline-delimited frames on stdin/stdout.

Strictly offline/defensive by default:
- Zero exploit generation, zero PoC payloads, zero live-site probing.
- Read-only SQLite URI access for inspection tools.
- Optional allowed-roots confinement via WP_AUDIT_ALLOWED_ROOTS.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cog5_agent.contracts import DEFAULT_PLUGIN_TOKEN_BUDGET, MAX_CONTEXT_LINES, MAX_PLUGIN_TOKEN_BUDGET

from .pipeline import STAGES, TRIAGE_MODES_SORTED, PipelineConfig, run_pipeline, validate_triage_mode, warn_if_mock_triage
from .registry import RegistryStore
from .scan_modes import ScanModeConfig, get_scan_mode, scan_mode_choices
from .stage_api import execute_cog_stage, inspect_run, read_run_artifact, run_batch_audits

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "wp-audit-harness"
SERVER_VERSION = "1.0.0"

_DEFAULT_ROOTS = (Path.cwd().resolve(),)


def _allowed_roots() -> tuple[Path, ...]:
    raw = os.environ.get("WP_AUDIT_ALLOWED_ROOTS", "").strip()
    if not raw:
        return _DEFAULT_ROOTS
    roots: list[Path] = []
    for part in raw.split(","):
        p = part.strip()
        if p:
            roots.append(Path(p).resolve())
    return tuple(roots) if roots else _DEFAULT_ROOTS


def _resolve_allowed_path(raw_path: str, *, must_exist: bool = False) -> Path:
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError("Path argument must be a non-empty string.")
    resolved = Path(raw_path).expanduser().resolve()
    roots = _allowed_roots()
    if not any(resolved == root or root in resolved.parents for root in roots):
        roots_str = ", ".join(str(r) for r in roots)
        raise PermissionError(
            f"Path '{resolved}' is outside allowed roots ({roots_str})."
        )
    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path does not exist: {resolved}")
    return resolved


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection:
    uri = f"file:{db_path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "run_audit",
        "description": (
            "Run the offline defensive WordPress plugin static-analysis pipeline "
            "(Cogs 1-6) on a local plugin directory or .zip archive and return "
            "the structured pipeline summary."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plugin_dir": {
                    "type": "string",
                    "description": "Absolute or allowed-root path to an extracted plugin directory.",
                },
                "plugin_zip": {
                    "type": "string",
                    "description": "Absolute or allowed-root path to a plugin .zip archive.",
                },
                "out_dir": {
                    "type": "string",
                    "description": "Output directory for cog artifacts and pipeline_summary.json.",
                },
                "stop_after": {
                    "type": "string",
                    "enum": list(STAGES),
                    "default": "cog6",
                    "description": "Stop cleanly after this stage.",
                },
                "scan_mode": {
                    "type": "string",
                    "enum": list(scan_mode_choices()),
                    "default": None,
                    "description": "Scan mode preset: " + ", ".join(scan_mode_choices()) + ".",
                },
                "triage_mode": {
                    "type": "string",
                    "enum": list(TRIAGE_MODES_SORTED),
                    "default": "real",
                    "description": "Cog 5 triage adapter mode (real = reachability-backed, default; mock = loud pattern-only, MOCK_UNVERIFIED).",
                },
                "slug": {"type": "string", "description": "Optional plugin slug override."},
                "as_of": {"type": "string", "description": "Optional ISO date (YYYY-MM-DD) for Cog 2."},
                "run_psalm": {"type": "boolean", "default": False},
                "run_opengrep": {"type": "boolean", "default": False},
                "run_phpstan": {"type": "boolean", "default": False},
                "run_php_worker": {"type": "boolean", "default": False},
                "run_echograph": {"type": "boolean", "default": False},
                "incremental": {"type": "boolean", "default": False},
                "wordfence_cache": {"type": "string"},
                "osv_cache": {"type": "string"},
                "github_cache": {"type": "string"},
                "registry_url": {"type": "string", "description": "Optional SQLite path or postgresql:// URL for version tracking."},
                "skip_if_seen": {"type": "boolean", "default": False, "description": "Skip audit if (slug, version) is already recorded in the registry."},
                "prefer_php_bridge": {"type": "boolean", "default": True},
                "require_php_bridge": {"type": "boolean", "default": False},
                "allow_python_fallback": {"type": "boolean", "default": True},
                "allow_tree_sitter_fallback": {"type": "boolean", "default": False},
                "program_policy": {"type": "string"},
                "own_bounty": {"type": "boolean", "default": False},
                "mvdp_index": {"type": "string"},
            },
            "required": ["out_dir"],
        },
    },
    {
        "name": "get_audit_summary",
        "description": "Read pipeline_summary.json from an audit output directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_dir": {
                    "type": "string",
                    "description": "Audit output directory containing pipeline_summary.json.",
                }
            },
            "required": ["out_dir"],
        },
    },
    {
        "name": "list_candidates",
        "description": (
            "Query candidate_paths from a Cog 4 or Cog 5 SQLite database in read-only mode."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string", "description": "Path to SQLite DB (e.g. cog4/gates.db or cog5/agent.db)."},
                "status": {"type": "string", "description": "Optional status filter (e.g. OPEN, KILLED)."},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500},
                "offset": {"type": "integer", "default": 0, "minimum": 0, "maximum": 1000000},
            },
            "required": ["db_path"],
        },
    },
    {
        "name": "query_code_graph",
        "description": (
            "Inspect indexed tables (entry_points, symbols, files) in Cog 3's "
            "code_graph.db in read-only mode."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "db_path": {"type": "string", "description": "Path to cog3/code_graph.db."},
                "table": {
                    "type": "string",
                    "enum": ["entry_points", "symbols", "files"],
                    "default": "entry_points",
                },
                "search": {"type": "string", "description": "Optional case-insensitive substring filter."},
                "limit": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500},
                "offset": {"type": "integer", "default": 0, "minimum": 0, "maximum": 1000000},
            },
            "required": ["db_path"],
        },
    },
    {
        "name": "run_tests",
        "description": "Run the wp-audit-harness unittest suite and report pass/fail output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "default": "test_*.py"},
            },
        },
    },
    {
        "name": "check_registry",
        "description": "Check whether a plugin (slug, version) has already been audited in the registry DB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string"},
                "version": {"type": "string"},
                "registry_url": {"type": "string"},
            },
            "required": ["slug", "version"],
        },
    },
    {
        "name": "diff_plugin_versions",
        "description": "Return added, removed, and changed PHP files between two audited plugin versions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string"},
                "old_version": {"type": "string"},
                "new_version": {"type": "string"},
                "registry_url": {"type": "string"},
            },
            "required": ["slug", "old_version", "new_version"],
        },
    },
    {
        "name": "list_registry_plugins",
        "description": "List recently audited plugin versions recorded in the registry DB.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {"type": "string"},
                "limit": {"type": "integer", "default": 100, "minimum": 1, "maximum": 1000},
                "registry_url": {"type": "string"},
            },
        },
    },
]


def _stage_tool(
    name: str,
    description: str,
    properties: dict[str, Any],
    required: list[str],
    *,
    read_only: bool = False,
    one_of: list[dict[str, Any]] | None = None,
    destructive: bool = False,
) -> dict[str, Any]:
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }
    if one_of:
        input_schema["oneOf"] = one_of
    return {
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": False,
        },
    }


_RUN_DIR = {"type": "string", "description": "Confined output directory containing run_manifest.json."}
_RUN_ID = {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"}
TOOL_DEFINITIONS.extend(
    [
        _stage_tool(
            "wp_audit_cog1_intake",
            "Run only Cog 1 on one local plugin directory or ZIP and create a versioned run.",
            {
                "run_dir": {"type": "string", "description": "New run output directory under an allowed root."},
                "run_id": _RUN_ID,
                "plugin_dir": {"type": "string"},
                "plugin_zip": {"type": "string"},
                "slug": {"type": "string"},
                "expected_version": {"type": "string"},
            },
            ["run_dir"],
            one_of=[
                {"required": ["plugin_dir"], "not": {"required": ["plugin_zip"]}},
                {"required": ["plugin_zip"], "not": {"required": ["plugin_dir"]}},
            ],
        ),
        _stage_tool(
            "wp_audit_cog2_eligibility",
            "Run only Cog 2 for a validated run after Cog 1; returns its policy decision and reasons.",
            {
                "run_dir": _RUN_DIR,
                "run_id": _RUN_ID,
                "as_of": {"type": "string", "description": "Optional evaluation date (YYYY-MM-DD)."},
                "mvdp_index": {"type": "string"},
                "program_policy": {"type": "string"},
                "own_bounty": {"type": "boolean", "default": False},
            },
            ["run_dir", "run_id"],
        ),
        _stage_tool(
            "wp_audit_cog3_graph",
            "Run only Cog 3 graph indexing for a validated run after eligibility.",
            {"run_dir": _RUN_DIR, "run_id": _RUN_ID, "incremental": {"type": "boolean", "default": False},
             "prefer_php_bridge": {"type": "boolean", "default": True},
             "require_php_bridge": {"type": "boolean", "default": False},
             "allow_python_fallback": {"type": "boolean", "default": True},
             "allow_tree_sitter_fallback": {"type": "boolean", "default": False}},
            ["run_dir", "run_id"],
        ),
        _stage_tool(
            "wp_audit_cog4_gates",
            "Run only Cog 4 deterministic gates and configured optional witnesses; unresolved coverage remains explicit.",
            {
                "run_dir": _RUN_DIR,
                "run_id": _RUN_ID,
                "run_psalm": {"type": "boolean", "default": False},
                "run_opengrep": {"type": "boolean", "default": False},
                "run_phpstan": {"type": "boolean", "default": False},
                "run_php_worker": {"type": "boolean", "default": False},
                "run_echograph": {"type": "boolean", "default": False},
                "use_builtin": {"type": "boolean", "default": True},
                "use_cpg": {"type": "boolean", "default": True},
                "rel_files": {"type": "array", "items": {"type": "string"}, "description": "Optional changed workspace-relative files."},
                "opengrep_full_sweep": {"type": "boolean", "default": False},
            },
            ["run_dir", "run_id"],
        ),
        _stage_tool(
            "wp_audit_cog5_triage",
            "Run only Cog 5 triage after Cog 4; real-mode cache gaps remain unknown and do not imply safety.",
            {
                "run_dir": _RUN_DIR,
                "run_id": _RUN_ID,
                "triage_mode": {"type": "string", "enum": list(TRIAGE_MODES_SORTED), "default": "real"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": MAX_PLUGIN_TOKEN_BUDGET},
                "context_lines": {"type": "integer", "minimum": 0, "maximum": MAX_CONTEXT_LINES},
                "wordfence_cache": {"type": "string"},
                "osv_cache": {"type": "string"},
                "github_cache": {"type": "string"},
            },
            ["run_dir", "run_id"],
        ),
        _stage_tool(
            "wp_audit_cog6_export",
            "Run only Cog 6 dedupe and exports after Cog 5; no packets are submitted automatically.",
            {
                "run_dir": _RUN_DIR,
                "run_id": _RUN_ID,
                "as_of": {"type": "string"},
                "wordfence_cache": {"type": "string"},
                "osv_cache": {"type": "string"},
                "github_cache": {"type": "string"},
                "scaffold_lab_packs": {"type": "boolean", "default": False},
            },
            ["run_dir", "run_id"],
        ),
        _stage_tool(
            "wp_audit_inspect_run",
            "Inspect a run manifest and verified artifact lineage without executing a Cog.",
            {"run_dir": _RUN_DIR, "run_id": _RUN_ID},
            ["run_dir", "run_id"],
            read_only=True,
        ),
        _stage_tool(
            "wp_audit_read_artifact",
            "Read a bounded UTF-8 artifact page by manifest name; binary databases and directories remain metadata-only.",
            {
                "run_dir": _RUN_DIR,
                "run_id": _RUN_ID,
                "artifact": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 100},
            },
            ["run_dir", "run_id", "artifact"],
            read_only=True,
        ),
        _stage_tool(
            "wp_audit_batch_audit",
            "Run explicitly requested complete offline audits for 1–25 local plugin directories or ZIPs.",
            {
                "out_dir": {"type": "string", "description": "Batch output root under an allowed root."},
                "run_php_worker": {"type": "boolean", "default": False},
                "run_echograph": {"type": "boolean", "default": False},
                "stop_after": {"type": "string", "enum": list(STAGES), "default": "cog6"},
                "triage_mode": {"type": "string", "enum": list(TRIAGE_MODES_SORTED), "default": "real"},
                "as_of": {"type": "string"},
                "prefer_php_bridge": {"type": "boolean", "default": True},
                "require_php_bridge": {"type": "boolean", "default": False},
                "allow_python_fallback": {"type": "boolean", "default": True},
                "allow_tree_sitter_fallback": {"type": "boolean", "default": False},
                "program_policy": {"type": "string"},
                "own_bounty": {"type": "boolean", "default": False},
                "mvdp_index": {"type": "string"},
                "plugins": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 25,
                    "items": {
                        "type": "object",
                        "properties": {
                            "plugin_dir": {"type": "string"},
                            "plugin_zip": {"type": "string"},
                            "slug": {"type": "string"},
                        },
                        "oneOf": [
                            {"required": ["plugin_dir"], "not": {"required": ["plugin_zip"]}},
                            {"required": ["plugin_zip"], "not": {"required": ["plugin_dir"]}},
                        ],
                        "additionalProperties": False,
                    },
                },
            },
            ["out_dir", "plugins"],
        ),
        _stage_tool(
            "wp_audit_runtime_lab_trace",
            "EXPLICITLY EXECUTES the selected local plugin inside a disposable, network-isolated WordPress lab. Not part of static audits; requires pinned local image digests and confirm_execution=true.",
            {
                "plugin_dir": {"type": "string"},
                "plugin_slug": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,62}$"},
                "plugin_file": {"type": "string"},
                "output_dir": {"type": "string"},
                "wordpress_image": {"type": "string"},
                "database_image": {"type": "string"},
                "confirm_execution": {"type": "boolean", "enum": [True]},
            },
            [
                "plugin_dir", "plugin_slug", "plugin_file", "output_dir", "wordpress_image",
                "database_image", "confirm_execution",
            ],
            destructive=True,
        ),
    ]
)


def _validate_schema_value(value: Any, schema: dict[str, Any], path: str) -> None:
    alternatives = schema.get("oneOf", [])
    matches = 0
    for alternative in alternatives:
        try:
            _validate_schema_value(value, alternative, path)
        except ValueError:
            continue
        else:
            matches += 1
    if alternatives and matches != 1:
        raise ValueError(f"{path} must match exactly one allowed schema.")
    forbidden = schema.get("not")
    if (
        isinstance(value, dict)
        and isinstance(forbidden, dict)
        and all(key in value for key in forbidden.get("required", []))
    ):
        raise ValueError(f"{path} contains a forbidden property combination.")

    expected_type = schema.get("type")
    type_matches = {
        "object": lambda item: isinstance(item, dict),
        "array": lambda item: isinstance(item, list),
        "string": lambda item: isinstance(item, str),
        "integer": lambda item: isinstance(item, int) and not isinstance(item, bool),
        "number": lambda item: isinstance(item, (int, float)) and not isinstance(item, bool),
        "boolean": lambda item: isinstance(item, bool),
    }
    if expected_type in type_matches and not type_matches[expected_type](value):
        raise ValueError(f"{path} must be {expected_type}.")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{path} must be one of {schema['enum']}.")
    if isinstance(value, str) and "pattern" in schema:
        import re

        if re.fullmatch(str(schema["pattern"]), value) is None:
            raise ValueError(f"{path} does not match the required format.")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError(f"{path} must be at least {schema['minimum']}.")
        if "maximum" in schema and value > schema["maximum"]:
            raise ValueError(f"{path} must be at most {schema['maximum']}.")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            raise ValueError(f"{path} must contain at least {schema['minItems']} items.")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ValueError(f"{path} must contain at most {schema['maxItems']} items.")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                _validate_schema_value(item, item_schema, f"{path}[{index}]")

    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                raise ValueError(f"{path} is missing required property {key!r}.")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(value) - set(properties))
            if unknown:
                raise ValueError(f"{path} has unknown properties: {', '.join(unknown)}.")
        for key, item in value.items():
            item_schema = properties.get(key)
            if isinstance(item_schema, dict):
                _validate_schema_value(item, item_schema, f"{path}.{key}")


def _handle_run_audit(args: dict[str, Any]) -> dict[str, Any]:
    _mode = validate_triage_mode(str(args.get("triage_mode", "real")))
    warn_if_mock_triage(_mode, surface="mcp.run_audit")
    plugin_dir_raw = args.get("plugin_dir")
    plugin_zip_raw = args.get("plugin_zip")
    if bool(plugin_dir_raw) == bool(plugin_zip_raw):
        raise ValueError("Provide exactly one of 'plugin_dir' or 'plugin_zip'.")

    plugin_dir = _resolve_allowed_path(plugin_dir_raw, must_exist=True) if plugin_dir_raw else None
    plugin_zip = _resolve_allowed_path(plugin_zip_raw, must_exist=True) if plugin_zip_raw else None
    out_dir = _resolve_allowed_path(str(args["out_dir"]), must_exist=False)


    program_policy = _resolve_allowed_path(args["program_policy"], must_exist=True) if args.get("program_policy") else None
    mvdp_index = _resolve_allowed_path(args["mvdp_index"], must_exist=True) if args.get("mvdp_index") else None
    wf_cache = _resolve_allowed_path(args["wordfence_cache"], must_exist=True) if args.get("wordfence_cache") else None
    osv_cache = _resolve_allowed_path(args["osv_cache"], must_exist=True) if args.get("osv_cache") else None
    gh_cache = _resolve_allowed_path(args["github_cache"], must_exist=True) if args.get("github_cache") else None

    # Apply scan mode preset.
    scan_cfg: ScanModeConfig | None = None
    if args.get("scan_mode"):
        scan_cfg = get_scan_mode(args["scan_mode"])

    config = PipelineConfig(
        out_dir=out_dir,
        plugin_dir=plugin_dir,
        plugin_zip=plugin_zip,
        slug=args.get("slug"),
        offline=True,
        triage_mode=str(args.get("triage_mode", "real")),
        stop_after=scan_cfg.stop_after if scan_cfg else str(args.get("stop_after", "cog6")),
        max_tokens=scan_cfg.max_tokens if scan_cfg else DEFAULT_PLUGIN_TOKEN_BUDGET,
        as_of=args.get("as_of"),
        run_psalm=scan_cfg.run_psalm if scan_cfg else bool(args.get("run_psalm", False)),
        run_opengrep=scan_cfg.run_opengrep if scan_cfg else bool(args.get("run_opengrep", False)),
        run_phpstan=scan_cfg.run_phpstan if scan_cfg else bool(args.get("run_phpstan", False)),
        run_php_worker=scan_cfg.run_php_worker if scan_cfg else bool(args.get("run_php_worker", False)),
        run_echograph=scan_cfg.run_echograph if scan_cfg else bool(args.get("run_echograph", False)),
        incremental=bool(args.get("incremental", False)),
        wordfence_cache=wf_cache,
        osv_cache=osv_cache,
        github_cache=gh_cache,
        registry_url=args.get("registry_url"),
        prefer_php_bridge=bool(args.get("prefer_php_bridge", True)),
        require_php_bridge=bool(args.get("require_php_bridge", False)),
        allow_python_fallback=bool(args.get("allow_python_fallback", True)),
        allow_tree_sitter_fallback=bool(args.get("allow_tree_sitter_fallback", False)),
        program_policy=program_policy,
        own_bounty=bool(args.get("own_bounty", False)),
        mvdp_index=mvdp_index,
        skip_if_seen=bool(args.get("skip_if_seen", False)),
        scan_mode=args.get("scan_mode"),
        wordfence_decjan_mode=scan_cfg.wordfence_decjan_mode if scan_cfg else False,
        eligible_classes=scan_cfg.eligible_classes if scan_cfg else None,
        hook_types=scan_cfg.hook_types if scan_cfg else None,
        focus_components=scan_cfg.focus_components if scan_cfg else None,
        launcher="mcp",
    )
    summary = run_pipeline(config)
    return summary.to_dict()


def _handle_cog_stage(stage: str, args: dict[str, Any]) -> dict[str, Any]:
    _mode = validate_triage_mode(str(args.get("triage_mode", "real")))
    warn_if_mock_triage(_mode, surface="mcp.cog_stage")
    run_dir = _resolve_allowed_path(str(args.get("run_dir", "")), must_exist=stage != "cog1")
    resolved = dict(args)
    resolved.setdefault("launcher", "mcp_stage")
    resolved["run_dir"] = run_dir
    path_fields = {
        "plugin_dir", "plugin_zip", "mvdp_index", "program_policy",
        "wordfence_cache", "osv_cache", "github_cache",
    }
    for field in path_fields:
        if resolved.get(field):
            resolved[field] = _resolve_allowed_path(str(resolved[field]), must_exist=True)
    if stage == "cog1":
        if resolved.get("plugin_dir") and not resolved["plugin_dir"].is_dir():
            raise ValueError("plugin_dir must refer to an existing directory.")
        if resolved.get("plugin_zip") and not resolved["plugin_zip"].is_file():
            raise ValueError("plugin_zip must refer to an existing file.")
    elif stage == "cog2":
        policy_path = resolved.get("program_policy")
        if policy_path and not (policy_path.is_file() or policy_path.is_dir()):
            raise ValueError("program_policy must be an existing file or directory.")
    for cache_name in ("mvdp_index", "wordfence_cache", "osv_cache", "github_cache"):
        cache_path = resolved.get(cache_name)
        if cache_path and not cache_path.is_file():
            raise ValueError(f"{cache_name} must be an existing file.")
    return execute_cog_stage(stage, run_dir, resolved)


def _handle_inspect_run(args: dict[str, Any]) -> dict[str, Any]:
    run_dir = _resolve_allowed_path(str(args["run_dir"]), must_exist=True)
    return inspect_run(run_dir, str(args["run_id"]))


def _handle_read_artifact(args: dict[str, Any]) -> dict[str, Any]:
    run_dir = _resolve_allowed_path(str(args["run_dir"]), must_exist=True)
    return read_run_artifact(
        run_dir,
        str(args["run_id"]),
        str(args["artifact"]),
        offset=int(args.get("offset", 0)),
        limit=int(args.get("limit", 100)),
    )


def _handle_batch_audit(args: dict[str, Any]) -> dict[str, Any]:
    _mode = validate_triage_mode(str(args.get("triage_mode", "real")))
    warn_if_mock_triage(_mode, surface="mcp.batch_audit")
    out_dir = _resolve_allowed_path(str(args["out_dir"]), must_exist=False)
    plugins = args.get("plugins")
    if not isinstance(plugins, list) or not 1 <= len(plugins) <= 25:
        raise ValueError("plugins must contain between 1 and 25 entries.")
    resolved_plugins: list[dict[str, Any]] = []
    for index, plugin in enumerate(plugins, start=1):
        if not isinstance(plugin, dict):
            raise ValueError(f"plugins[{index - 1}] must be an object.")
        item = dict(plugin)
        for field in ("plugin_dir", "plugin_zip"):
            if item.get(field):
                item[field] = _resolve_allowed_path(str(item[field]), must_exist=True)
        resolved_plugins.append(item)
    program_policy = _resolve_allowed_path(args["program_policy"], must_exist=True) if args.get("program_policy") else None
    mvdp_index = _resolve_allowed_path(args["mvdp_index"], must_exist=True) if args.get("mvdp_index") else None
    return run_batch_audits(
        out_dir,
        resolved_plugins,
        run_php_worker=bool(args.get("run_php_worker", False)),
        launcher="mcp_batch",
        stop_after=str(args.get("stop_after", "cog6")),
        triage_mode=str(args.get("triage_mode", "real")),
        as_of=args.get("as_of"),
        prefer_php_bridge=bool(args.get("prefer_php_bridge", True)),
        require_php_bridge=bool(args.get("require_php_bridge", False)),
        allow_python_fallback=bool(args.get("allow_python_fallback", True)),
        allow_tree_sitter_fallback=bool(args.get("allow_tree_sitter_fallback", False)),
        mvdp_index=mvdp_index,
        own_bounty=bool(args.get("own_bounty", False)),
        program_policy=program_policy,
    )


def _handle_runtime_lab_trace(args: dict[str, Any]) -> dict[str, Any]:
    from runtime_lab.runner import run_runtime_trace

    plugin_dir = _resolve_allowed_path(str(args["plugin_dir"]), must_exist=True)
    output_dir = _resolve_allowed_path(str(args["output_dir"]), must_exist=False)
    if not plugin_dir.is_dir():
        raise ValueError("plugin_dir must refer to an existing extracted plugin directory.")
    result = run_runtime_trace(
        plugin_dir=plugin_dir,
        plugin_slug=str(args["plugin_slug"]),
        plugin_file=str(args["plugin_file"]),
        output_dir=output_dir,
        allowed_roots=_allowed_roots(),
        wordpress_image=str(args["wordpress_image"]),
        database_image=str(args["database_image"]),
        confirm_execution=args.get("confirm_execution") is True,
    )
    return asdict(result)


def _handle_get_audit_summary(args: dict[str, Any]) -> dict[str, Any]:
    out_dir = _resolve_allowed_path(str(args["out_dir"]), must_exist=True)
    summary_path = out_dir / "pipeline_summary.json"
    if not summary_path.is_file():
        raise FileNotFoundError(f"Missing pipeline_summary.json in {out_dir}")
    return json.loads(summary_path.read_text(encoding="utf-8"))


def _handle_list_candidates(args: dict[str, Any]) -> dict[str, Any]:
    db_path = _resolve_allowed_path(str(args["db_path"]), must_exist=True)
    limit = max(1, min(500, int(args.get("limit", 50))))
    offset = max(0, min(1_000_000, int(args.get("offset", 0))))
    status = args.get("status")

    conn = _open_ro_sqlite(db_path)
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(candidate_paths)").fetchall()}
        if not cols:
            return {"candidates": [], "count": 0, "total_count": 0, "has_more": False, "note": "No candidate_paths table found."}
        order_column = "id" if "id" in cols else "path_id"
        if status:
            total = int(conn.execute(
                "SELECT COUNT(*) FROM candidate_paths WHERE status = ?", (str(status),)
            ).fetchone()[0])
            rows = conn.execute(
                f"SELECT * FROM candidate_paths WHERE status = ? ORDER BY {order_column} LIMIT ? OFFSET ?",
                (str(status), limit + 1, offset),
            ).fetchall()
        else:
            total = int(conn.execute("SELECT COUNT(*) FROM candidate_paths").fetchone()[0])
            rows = conn.execute(
                f"SELECT * FROM candidate_paths ORDER BY {order_column} LIMIT ? OFFSET ?",
                (limit + 1, offset),
            ).fetchall()
        has_more = len(rows) > limit
        items = [dict(r) for r in rows[:limit]]
        return {"candidates": items, "count": len(items), "total_count": total, "offset": offset, "has_more": has_more}
    finally:
        conn.close()


def _handle_query_code_graph(args: dict[str, Any]) -> dict[str, Any]:
    db_path = _resolve_allowed_path(str(args["db_path"]), must_exist=True)
    table = str(args.get("table", "entry_points"))
    if table not in {"entry_points", "symbols", "files"}:
        raise ValueError(f"Unsupported table: {table}")
    limit = max(1, min(500, int(args.get("limit", 50))))
    offset = max(0, min(1_000_000, int(args.get("offset", 0))))
    search = str(args.get("search") or "").strip().lower()
    like = f"%{search}%"

    conn = _open_ro_sqlite(db_path)
    try:
        if table == "entry_points":
            where = "WHERE lower(coalesce(e.hook_name, '') || ' ' || coalesce(e.auth_context, '') || ' ' || coalesce(e.permission_callback, '') || ' ' || coalesce(s.fqname, '') || ' ' || coalesce(f.path, '')) LIKE ?" if search else ""
            rows = conn.execute(
                f"""
                SELECT e.hook_type, e.hook_name, e.auth_context, e.permission_callback,
                       s.fqname AS callback, f.path AS file, s.start_line
                FROM entry_points e
                LEFT JOIN symbols s ON s.id = e.callback_symbol_id
                LEFT JOIN files f ON f.id = s.file_id
                {where}
                ORDER BY e.id
                LIMIT ? OFFSET ?
                """,
                ((like, limit + 1, offset) if search else (limit + 1, offset)),
            ).fetchall()
        elif table == "symbols":
            where = "WHERE lower(coalesce(s.fqname, '') || ' ' || coalesce(s.type, '') || ' ' || coalesce(s.role_tag, '') || ' ' || coalesce(f.path, '')) LIKE ?" if search else ""
            rows = conn.execute(
                f"""
                SELECT s.id, s.fqname, s.type AS sym_type, s.role_tag, s.confidence,
                       s.start_line, s.end_line, f.path AS file
                FROM symbols s
                LEFT JOIN files f ON f.id = s.file_id
                {where}
                ORDER BY s.fqname
                LIMIT ? OFFSET ?
                """,
                ((like, limit + 1, offset) if search else (limit + 1, offset)),
            ).fetchall()
        else:
            where = "WHERE lower(coalesce(path, '') || ' ' || coalesce(content_hash, '') || ' ' || coalesce(ast_hash, '')) LIKE ?" if search else ""
            rows = conn.execute(
                f"SELECT id, path, content_hash, ast_hash FROM files {where} ORDER BY path LIMIT ? OFFSET ?",
                ((like, limit + 1, offset) if search else (limit + 1, offset)),
            ).fetchall()

        has_more = len(rows) > limit
        items = [dict(r) for r in rows[:limit]]
        return {"table": table, "rows": items, "count": len(items), "offset": offset, "has_more": has_more}
    finally:
        conn.close()


def _handle_run_tests(args: dict[str, Any]) -> dict[str, Any]:
    repo_root = Path(__file__).resolve().parent.parent
    pattern = str(args.get("pattern") or "test_*.py")
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", pattern],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    return {
        "exit_code": proc.returncode,
        "ok": proc.returncode == 0,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-4000:],
    }


def _handle_check_registry(args: dict[str, Any]) -> dict[str, Any]:
    with RegistryStore(args.get("registry_url")) as reg:
        row = reg.lookup_version(str(args["slug"]), str(args["version"]))
        return {"found": row is not None, "record": row, "backend": reg.backend}


def _handle_diff_plugin_versions(args: dict[str, Any]) -> dict[str, Any]:
    with RegistryStore(args.get("registry_url")) as reg:
        diff = reg.diff_versions(str(args["slug"]), str(args["old_version"]), str(args["new_version"]))
        return diff.to_dict()


def _handle_list_registry_plugins(args: dict[str, Any]) -> dict[str, Any]:
    with RegistryStore(args.get("registry_url")) as reg:
        rows = reg.list_plugins(slug=args.get("slug"), limit=int(args.get("limit", 100)))
        return {"plugins": rows, "count": len(rows), "backend": reg.backend}


_TOOL_HANDLERS = {
    "run_audit": _handle_run_audit,
    "wp_audit_cog1_intake": lambda args: _handle_cog_stage("cog1", args),
    "wp_audit_cog2_eligibility": lambda args: _handle_cog_stage("cog2", args),
    "wp_audit_cog3_graph": lambda args: _handle_cog_stage("cog3", args),
    "wp_audit_cog4_gates": lambda args: _handle_cog_stage("cog4", args),
    "wp_audit_cog5_triage": lambda args: _handle_cog_stage("cog5", args),
    "wp_audit_cog6_export": lambda args: _handle_cog_stage("cog6", args),
    "wp_audit_inspect_run": _handle_inspect_run,
    "wp_audit_read_artifact": _handle_read_artifact,
    "wp_audit_batch_audit": _handle_batch_audit,
    "wp_audit_runtime_lab_trace": _handle_runtime_lab_trace,
    "get_audit_summary": _handle_get_audit_summary,
    "list_candidates": _handle_list_candidates,
    "query_code_graph": _handle_query_code_graph,
    "run_tests": _handle_run_tests,
    "check_registry": _handle_check_registry,
    "diff_plugin_versions": _handle_diff_plugin_versions,
    "list_registry_plugins": _handle_list_registry_plugins,
}


def handle_rpc_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "params must be a JSON object."},
        }

    if req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be a JSON object."},
            }
        handler = _TOOL_HANDLERS.get(str(name))
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            }
        try:
            tool_definition = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == str(name))
            _validate_schema_value(arguments, tool_definition["inputSchema"], "arguments")
            payload = handler(arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "structuredContent": {"error": str(exc)},
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP messages on stdin/stdout."""
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(msg, dict):
            continue

        resp = handle_rpc_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
