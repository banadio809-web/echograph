"""Cog 3 PHP Surface & Call-Graph Indexer."""

from __future__ import annotations

import json
import hashlib
import os
import re
import shutil
import sqlite3
import sys
import subprocess
import threading
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple

from .db import CodeGraphDB
from .bridge.protocol import BridgeProtocolError, PROTOCOL_VERSION
from .bridge.receipts import write_duckdb_receipts, write_receipt_jsonl
from .bridge.worker import BridgeCallResult, PHPBridgeWorkerPool
from .php_parser_fallback import compute_content_hash, parse_php_file_fallback
from .stub_generator import generate_entry_stubs
from .tree_sitter_fallback import parse_tree_sitter_fallback, tree_sitter_php_version


class BridgeRequiredError(RuntimeError):
    """Raised when require_php_bridge (fail-closed mode) cannot get a
    successful canonical bridge parse for a file."""


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


_DEGRADED_LABEL = "degraded"

CONTRACT_PATH = Path(__file__).with_name("wp_stubs_contract.json")


def _ast_cache_enabled() -> bool:
    # Same flag that gates the sieve: zip_stream_sieve_ast_cache.
    return os.environ.get("WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE", "").strip().lower() in {"1", "true", "yes", "on"}


def _ast_parser_version(bridge_result: Any) -> str:
    if bridge_result is not None and getattr(bridge_result, "parser", None):
        return str(bridge_result.parser)
    return "python-fallback-v1"
PHP_BRIDGE_SCRIPT = Path(__file__).with_name("php_bridge") / "parse_plugin.php"
PHP_BRIDGE_AUTOLOAD = Path(__file__).with_name("php_bridge") / "vendor" / "autoload.php"

_ALLOWED_ROLES = frozenset({"guard", "sanitizer", "sink", "helper", "none"})
_WINDOWS_PATH_RE = re.compile(r"(?i)\b[A-Z]:[\\/](?:[^\s\"']+[\\/])*[^\s\"']+")
_POSIX_PATH_RE = re.compile(r"(?<![:\w])/(?:[^/\s\"']+/)*[^/\s\"']+")


def _redact_bridge_text(value: str, workspace_root: Path | None = None) -> str:
    text = value[:65536]
    if workspace_root is not None:
        text = text.replace(str(workspace_root.resolve()), "<plugin-root>")
    text = _WINDOWS_PATH_RE.sub("<host-path>", text)
    text = _POSIX_PATH_RE.sub("<host-path>", text)
    return text[-65536:]


@dataclass
class IndexResult:
    plugin_slug: str
    engine: str
    files_total: int = 0
    files_indexed: int = 0
    files_skipped_content: int = 0
    files_skipped_ast: int = 0
    files_removed: int = 0
    symbols_count: int = 0
    entry_points_count: int = 0
    call_edges_count: int = 0
    unresolved_dynamic_edges: int = 0
    stubs_generated: int = 0
    semantic_facts_count: int = 0
    include_edges_count: int = 0
    resolved_include_edges_count: int = 0
    unresolved_include_edges_count: int = 0
    inheritance: List[Dict[str, str]] = field(default_factory=list)
    cache_fingerprint: str = ""
    cache_invalidated: bool = False
    cache_invalidation_reason: str = ""
    cache_fingerprint_components: Dict[str, str] = field(default_factory=dict)
    bridge_status: str = "not_requested"
    # Section 9 item 3: single degraded-fallback label. True whenever ANY
    # file was produced without a successful canonical bridge parse
    # (partial/error per-file, startup failure, unavailable bridge, or an
    # explicitly requested Python fallback). Receipts and run summaries
    # must check this flag rather than re-deriving it from bridge_status.
    degraded: bool = False
    degraded_reasons: List[str] = field(default_factory=list)
    degraded_files: List[str] = field(default_factory=list)
    bridge_protocol_version: str = "not_used"
    bridge_php_version: str = "not_used"
    bridge_parser_version: str = "not_used"
    bridge_cgroup_mode: str = "not_used"
    bridge_tree_sitter_version: str = "not_installed"
    bridge_tree_sitter_fallback_files: int = 0
    bridge_worker_count: int = 0
    bridge_requests: int = 0
    bridge_partial_files: int = 0
    bridge_restarts: int = 0
    bridge_errors: List[Dict[str, Any]] = field(default_factory=list)
    bridge_stderr_summary: str = ""
    bridge_receipt_path: str = ""
    bridge_receipt_count: int = 0
    bridge_receipt_chain_hash: str = ""
    bridge_receipt_duckdb_path: str = ""
    bridge_receipt_duckdb_status: str = "not_requested"
    bridge_quarantined_files: int = 0
    bridge_metrics: Dict[str, Any] = field(default_factory=dict)


def _load_contract_roles() -> Dict[str, Tuple[str, float]]:
    """Build fqname/short-name -> (role_tag, confidence) from wp_stubs_contract.json."""
    mapping: Dict[str, Tuple[str, float]] = {}
    if not CONTRACT_PATH.exists():
        return mapping
    data = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    categories = data.get("categories", {})
    for category_name, cat in categories.items():
        if not isinstance(cat, dict):
            continue
        role = cat.get("role_tag")
        if role not in _ALLOWED_ROLES:
            continue
        for key in ("functions", "methods", "classes"):
            for name in cat.get(key, []):
                mapping[name] = (role, 0.95)
                mapping[str(name).split("::")[-1]] = (role, 0.95)
    return mapping


def _classify_hook(hook: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Map a parsed WP hook call into (hook_type, auth_context) or None if non-entry filter."""
    api = str(hook.get("api", ""))
    name = str(hook.get("hook_name", ""))
    perm = hook.get("permission_callback")

    if api == "register_rest_route":
        # WordPress dispatch only runs the permission check when the
        # callback is non-empty (!empty()). '__return_true' AND an empty
        # string / null callback both mean PUBLIC (Context7-verified
        # against developer.wordpress.org register_rest_route docs).
        # A non-empty named callback is permission-checked.
        _perm = perm.strip().strip("'\"") if isinstance(perm, str) else perm
        if _perm in ("__return_true", "", "null") and perm is not None:
            return "rest", "rest_public_return_true"
        if perm is not None and _perm:
            return "rest", "rest_permission_checked"
        return "rest", "unknown"

    if api == "add_shortcode":
        return "shortcode", "unknown"

    if api == "register_block_type":
        return "block", "unknown"

    if api in ("add_action", "add_filter"):
        if name.startswith("wp_ajax_nopriv_"):
            return "ajax_nopriv", "unauthenticated"
        if name.startswith("wp_ajax_"):
            return "ajax", "authenticated_any"
        if name.startswith("admin_post_nopriv_"):
            return "admin_post", "unauthenticated"
        if name.startswith("admin_post_"):
            return "admin_post", "authenticated_any"
        if name == "admin_init":
            return "admin_init", "admin_only"
        if name == "init":
            return "init", "unauthenticated"
        if name == "template_redirect":
            return "template_redirect", "unauthenticated"

    return None


class Cog3Indexer:
    """Indexes scoped PHP files into code_graph.db and emits synthetic WP stubs."""

    def __init__(
        self,
        manifest_path: str | Path,
        eligibility_path: str | Path,
        db_path: str | Path,
        stubs_dir: str | Path,
        prefer_php_bridge: bool = True,
        php_worker_count: int | None = None,
        allow_python_fallback: bool = True,
        allow_tree_sitter_fallback: bool = False,
        require_php_bridge: bool = False,
        graph_port: Any | None = None,
        indexed_at: str | None = None,
        receipt_dir: str | Path | None = None,
    ) -> None:
        self.manifest_path = Path(manifest_path)
        self.eligibility_path = Path(eligibility_path)
        self.graph_port = graph_port
        self.db_path = Path(graph_port.db_path if graph_port is not None else db_path)
        self.stubs_dir = Path(stubs_dir)
        self.prefer_php_bridge = prefer_php_bridge
        self.php_worker_count = php_worker_count
        # Section 9 item 3: fallbacks are opt-in and always labelled degraded.
        # Python fallback defaults ON only so local/dev runs without PHP still
        # work; tree-sitter requires an explicit opt-in; require_php_bridge
        # fails closed (raises) instead of falling back.
        self.allow_python_fallback = allow_python_fallback
        self.allow_tree_sitter_fallback = allow_tree_sitter_fallback
        self.require_php_bridge = require_php_bridge
        self._degraded_files: List[str] = []
        self._degraded_lock = threading.Lock()
        self._fallback_files: List[Dict[str, Any]] = []
        self.indexed_at = indexed_at
        self.receipt_dir = Path(receipt_dir) if receipt_dir is not None else self.db_path.parent
        self.contract_roles = _load_contract_roles()
        self._php_bin = shutil.which("php") if prefer_php_bridge else None
        self._bridge_startup_error: str | None = None
        self._bridge_startup_exit_status: int | None = None
        self._bridge_file_errors: List[Dict[str, Any]] = []
        self._bridge_error_lock = threading.Lock()
        self._bridge_receipts: List[Dict[str, Any]] = []
        self._bridge_receipts_truncated = False
        self._use_bridge = bool(
            self._php_bin and PHP_BRIDGE_SCRIPT.exists() and PHP_BRIDGE_AUTOLOAD.exists()
        )

    @staticmethod
    def _hash_file(path: Path) -> str:
        if not path.is_file():
            return "missing"
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    @classmethod
    def _hash_paths(cls, paths: List[Path]) -> str:
        repository_root = Path(__file__).resolve().parent.parent
        entries = []
        for path in paths:
            resolved = Path(path).resolve()
            try:
                label = resolved.relative_to(repository_root).as_posix()
            except ValueError:
                label = "external/" + resolved.name
            entries.append((label, resolved))
        digest = hashlib.sha256()
        for label, resolved in sorted(entries, key=lambda item: item[0]):
            encoded = label.encode("utf-8")
            digest.update(len(encoded).to_bytes(4, "big"))
            digest.update(encoded)
            digest.update(cls._hash_file(resolved).encode("ascii"))
        return digest.hexdigest()

    @classmethod
    def _hash_directory(cls, directory: Path) -> str:
        if not directory.is_dir():
            return "missing"
        return cls._hash_paths(
            [path for path in directory.rglob("*") if path.is_file() and not path.is_symlink()]
        )

    def _php_runtime_version(self) -> str:
        if not self._php_bin:
            return "not_configured"
        try:
            result = subprocess.run(
                [self._php_bin, "-n", "--version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"
        first_line = (result.stdout or result.stderr).splitlines()
        return first_line[0][:200] if first_line else "unknown"

    def _cache_fingerprint_components(
        self,
        eligibility: Dict[str, Any],
        plugin_identity: Dict[str, str],
    ) -> Dict[str, str]:
        repository_root = Path(__file__).resolve().parent.parent
        gate_root = repository_root / "cog4_gates"
        try:
            project = tomllib.loads((repository_root / "pyproject.toml").read_text(encoding="utf-8"))
            harness_version = str(project.get("project", {}).get("version", "unknown"))
        except (OSError, tomllib.TOMLDecodeError):
            harness_version = "unknown"
        bridge_root = PHP_BRIDGE_SCRIPT.parent
        parser_files = [
            Path(__file__).resolve(),
            PHP_BRIDGE_SCRIPT.resolve(),
            (bridge_root / "FrameIO.php").resolve(),
            (bridge_root / "composer.json").resolve(),
            (bridge_root / "composer.lock").resolve(),
            (Path(__file__).with_name("bridge") / "protocol.py").resolve(),
            (Path(__file__).with_name("bridge") / "worker.py").resolve(),
            (Path(__file__).with_name("bridge") / "receipts.py").resolve(),
            (Path(__file__).with_name("bridge") / "request.schema.json").resolve(),
            (Path(__file__).with_name("bridge") / "response.schema.json").resolve(),
            (Path(__file__).with_name("bridge") / "handshake.schema.json").resolve(),
            (Path(__file__).with_name("bridge") / "receipt.schema.json").resolve(),
            (Path(__file__).with_name("tree_sitter_fallback.py")).resolve(),
        ]
        if self._use_bridge:
            parser_files.append(PHP_BRIDGE_AUTOLOAD.resolve())
            installed_packages = PHP_BRIDGE_AUTOLOAD.parent / "installed.json"
            parser_files.append(installed_packages.resolve())
        role_inputs = json.dumps(
            {
                "eligible_classes": sorted(
                    {str(c).lstrip("\\") for c in eligibility.get("eligible_classes", [])}
                ),
                "role_mask": {
                    str(k).lstrip("\\"): str(v)
                    for k, v in eligibility.get("role_mask", {}).items()
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return {
            "harness_version": harness_version,
            "python_version": sys.version.split()[0],
            "harness_source_sha256": self._hash_paths(
                [
                    repository_root / "pyproject.toml",
                    repository_root / "wp_audit_harness" / "pipeline.py",
                    Path(__file__).resolve(),
                    repository_root / "cog3_graph" / "db.py",
                ]
            ),
            "parser_engine": "nikic/php-parser-5" if self._use_bridge else "python-fallback-ast",
            "parser_protocol_version": PROTOCOL_VERSION,
            "php_runtime_version": self._php_runtime_version(),
            "tree_sitter_php_version": tree_sitter_php_version(),
            "php_worker_count_config": os.environ.get("COG3_PHP_WORKERS", "auto"),
            "php_memory_budget_mb": os.environ.get("COG3_PHP_MEMORY_BUDGET_MB", "platform-default"),
            "parser_source_sha256": self._hash_paths(parser_files),
            "php_binary": str(Path(self._php_bin).resolve()) if self._php_bin else "not_used",
            "ruleset_sha256": self._hash_directory(gate_root / "rules"),
            "gate_logic_sha256": self._hash_paths(
                [gate_root / "gates.py", gate_root / "semantic_evidence.py"]
            ),
            "wp_stub_contract_sha256": self._hash_paths(
                [CONTRACT_PATH.resolve(), Path(__file__).with_name("stub_generator.py").resolve()]
            ),
            "eligibility_roles_sha256": hashlib.sha256(role_inputs).hexdigest(),
            "plugin_identity_sha256": hashlib.sha256(
                json.dumps(
                    {"slug": plugin_identity.get("slug", "")},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest(),
        }

    def _emit_semantic_facts(
        self,
        db: CodeGraphDB,
        file_id: int,
        parsed: Dict[str, Any],
        contract: Dict[str, Any],
        source_hash: str,
    ) -> int:
        categories = contract.get("categories", {})
        storage = categories.get("storage", {})
        request_sources = categories.get("request_sources", {})
        request_methods = {
            str(name).split("::")[-1].lower()
            for name in request_sources.get("methods", [])
        }
        sink_category = categories.get("sinks", {})
        sink_names = {
            str(name).split("::")[-1].lower()
            for name in sink_category.get("functions", []) + sink_category.get("methods", [])
        }
        filesystem_names = {
            str(name).split("::")[-1].lower()
            for name in categories.get("wordpress_filesystem", {}).get("methods", [])
        }
        archive_category = categories.get("archive_extractors", {})
        archive_names = {
            str(name).split("::")[-1].lower()
            for name in archive_category.get("methods", []) + archive_category.get("functions", [])
        }
        storage_writers = {str(name).lower(): spec for name, spec in storage.get("writers", {}).items()}
        storage_readers = {str(name).lower(): spec for name, spec in storage.get("readers", {}).items()}
        transforms = {
            str(name).lower(): str(inverse).lower()
            for pair in categories.get("reversible_transforms", {}).get("pairs", [])
            if isinstance(pair, list) and len(pair) == 2
            for name, inverse in (pair, (pair[1], pair[0]))
        }
        magic_methods = {
            str(name).lower()
            for name in categories.get("deserialization", {}).get("magic_methods", [])
        }
        upload_hooks = {
            str(name).lower()
            for name in (
                categories.get("upload_hooks_filters", {}).get("hooks", [])
                + categories.get("upload_hooks_filters", {}).get("filters", [])
            )
        }
        sanitizers = categories.get("escaping", {}).get("functions", []) + categories.get("sanitization", {}).get("functions", [])
        sanitizer_names = {str(name).lower() for name in sanitizers}
        sanitizer_context = {
            "esc_html": "html_text",
            "esc_attr": "html_attribute",
            "esc_url": "url",
            "esc_js": "javascript_string",
            "wp_kses_post": "html_text",
            "wp_kses": "html_context_unknown",
        }
        file_symbols = db.conn.execute(
            "SELECT id, fqname FROM symbols WHERE file_id = ?", (file_id,)
        ).fetchall()
        symbol_ids = {str(row["fqname"]).lstrip("\\"): int(row["id"]) for row in file_symbols}
        fact_count = 0

        def emit(
            caller: str | None,
            fact_type: str,
            subject: str,
            object_name: str,
            line: int,
            evidence: Dict[str, Any],
            confidence: float = 0.8,
        ) -> None:
            nonlocal fact_count
            if not caller:
                return
            symbol_id = symbol_ids.get(str(caller).lstrip("\\"))
            if symbol_id is None:
                return
            db.upsert_semantic_fact(
                file_id=file_id,
                symbol_id=symbol_id,
                fact_type=fact_type,
                subject=subject,
                object_name=object_name,
                line=line,
                source_hash=source_hash,
                evidence={
                    **evidence,
                    "authority": "candidate_only",
                    "contract_version": contract.get("contract_version", "unknown"),
                },
                confidence=confidence,
            )
            fact_count += 1

        for source in parsed.get("superglobals", []):
            name = str(source.get("name", ""))
            emit(
                source.get("caller"),
                "request_source",
                str(source.get("caller", "")),
                name,
                int(source.get("line", 0)),
                {"source_kind": "superglobal_or_rest_request"},
            )

        for call in parsed.get("calls", []):
            caller = call.get("caller")
            raw_callee = str(call.get("raw_callee") or call.get("callee") or "")
            short_name = raw_callee.rsplit("->", 1)[-1].rsplit("::", 1)[-1].rsplit("\\", 1)[-1].lower()
            args = [str(value) for value in call.get("arguments", [])]
            line = int(call.get("line", 0))
            base_evidence = {
                "raw_callee": raw_callee,
                "arguments": args,
                "call_resolution": "resolved" if call.get("callee") else "unresolved_receiver_or_dynamic",
            }
            if short_name in request_methods:
                emit(caller, "request_source", str(caller or ""), short_name, line, base_evidence)
            if short_name in sink_names:
                emit(
                    caller,
                    "security_sink",
                    str(caller or ""),
                    short_name,
                    line,
                    {**base_evidence, "argument_binding_verified": False},
                )
            if short_name in filesystem_names:
                emit(
                    caller,
                    "filesystem_write_sink",
                    str(caller or ""),
                    short_name,
                    line,
                    {**base_evidence, "receiver_type_verified": False},
                )
            if short_name in archive_names:
                emit(
                    caller,
                    "archive_extraction_sink",
                    str(caller or ""),
                    short_name,
                    line,
                    {**base_evidence, "member_validation_verified": False},
                )
            if short_name in storage_writers or short_name in storage_readers:
                direction = "write" if short_name in storage_writers else "read"
                specification = storage_writers.get(short_name) or storage_readers.get(short_name) or {}
                emit(
                    caller,
                    f"storage_{direction}",
                    str(caller or ""),
                    short_name,
                    line,
                    {
                        **base_evidence,
                        "argument_positions": specification,
                        "key_value_relation_verified": False,
                    },
                )
            if short_name in transforms:
                emit(
                    caller,
                    "reversible_transform_call",
                    str(caller or ""),
                    short_name,
                    line,
                    {
                        **base_evidence,
                        "inverse_transform": transforms[short_name],
                        "same_value_flow_verified": False,
                    },
                )
            if short_name == "unserialize":
                options = args[1] if len(args) > 1 else ""
                has_false = bool(re.search(
                    r"['\"]allowed_classes['\"]\s*=>\s*false\b", options, re.IGNORECASE
                ))
                emit(
                    caller,
                    "deserialization_options",
                    str(caller or ""),
                    "allowed_classes_false_present" if has_false else "missing_or_unknown",
                    line,
                    {
                        **base_evidence,
                        "class_allowlist_is_sufficient_safety_proof": False,
                    },
                )
            wrapper = next(
                (
                    str(value).lower()
                    for value in categories.get("stream_wrappers", [])
                    if any(str(value).lower() in arg.lower() for arg in args)
                ),
                "",
            )
            if wrapper:
                emit(
                    caller,
                    "stream_wrapper_reference",
                    str(caller or ""),
                    wrapper,
                    line,
                    {**base_evidence, "taint_binding_verified": False},
                )
            if short_name in sanitizer_names:
                emit(
                    caller,
                    "sanitizer_call",
                    str(caller or ""),
                    short_name,
                    line,
                    {
                        **base_evidence,
                        "output_or_sink_context": sanitizer_context.get(short_name, "typed_context_required"),
                        "taint_argument_relation_verified": False,
                    },
                )
            if short_name in {"current_user_can", "user_can", "wp_verify_nonce", "check_ajax_referer"}:
                emit(
                    caller,
                    "guard_call",
                    str(caller or ""),
                    short_name,
                    line,
                    {**base_evidence, "dominates_sink": False, "failure_halts": False},
                )

        for hook in parsed.get("hooks", []):
            hook_name = str(hook.get("hook_name", "")).lower()
            if hook_name in upload_hooks:
                emit(
                    hook.get("caller"),
                    "upload_hook_filter",
                    str(hook.get("api", "")),
                    hook_name,
                    int(hook.get("line", 0)),
                    {
                        "callback": (hook.get("callback") or {}).get("fqname"),
                        "upload_policy_relation_verified": False,
                    },
                )

        for symbol in parsed.get("symbols", []):
            fqname = str(symbol.get("fqname", "")).lstrip("\\")
            method_name = fqname.split("::")[-1].lower()
            if symbol.get("type") == "method" and method_name in magic_methods:
                emit(
                    fqname,
                    "deserialization_magic_method",
                    fqname,
                    method_name,
                    int(symbol.get("start_line", 0)),
                    {
                        "start_line": int(symbol.get("start_line", 0)),
                        "end_line": int(symbol.get("end_line", 0)),
                        "side_effect_reachability_verified": False,
                    },
                )
            for assignment in symbol.get("assignments", []):
                rhs = str(assignment.get("rhs", ""))
                for transform_name, inverse_name in transforms.items():
                    if re.search(rf"\b{re.escape(transform_name)}\s*\(", rhs, re.IGNORECASE):
                        emit(
                            fqname,
                            "reversible_transform_assignment",
                            str(assignment.get("target", "")),
                            transform_name,
                            int(assignment.get("line", 0)),
                            {
                                "source_expression": rhs,
                                "inverse_transform": inverse_name,
                                "same_value_flow_verified": False,
                            },
                        )
        return fact_count

    def _start_php_worker(self, plugin_file_count: int = 0) -> Optional[PHPBridgeWorkerPool]:
        if not (self._use_bridge and self._php_bin):
            return None
        try:
            requested_workers = self.php_worker_count
            if requested_workers is None and os.environ.get("COG3_PHP_WORKERS"):
                try:
                    requested_workers = int(os.environ["COG3_PHP_WORKERS"])
                except ValueError as exc:
                    raise BridgeProtocolError("COG3_PHP_WORKERS must be an integer from 1 to 4.", "E_BAD_REQUEST") from exc
            memory_budget = None
            if os.environ.get("COG3_PHP_MEMORY_BUDGET_MB"):
                try:
                    memory_budget = int(os.environ["COG3_PHP_MEMORY_BUDGET_MB"]) * 1024 * 1024
                except ValueError as exc:
                    raise BridgeProtocolError(
                        "COG3_PHP_MEMORY_BUDGET_MB must be a positive integer.", "E_BAD_REQUEST"
                    ) from exc
                if memory_budget <= 0:
                    raise BridgeProtocolError(
                        "COG3_PHP_MEMORY_BUDGET_MB must be a positive integer.", "E_BAD_REQUEST"
                    )
            return PHPBridgeWorkerPool.create(
                self._php_bin,
                PHP_BRIDGE_SCRIPT,
                PHP_BRIDGE_AUTOLOAD,
                worker_count=requested_workers,
                memory_budget_bytes=memory_budget,
                plugin_file_count=plugin_file_count,
            )
        except (OSError, BridgeProtocolError, ValueError) as exc:
            self._bridge_startup_error = str(exc)[:500]
            self._bridge_startup_exit_status = getattr(exc, "exit_status", None)
            return None

    def _parse_file(
        self,
        abs_path: Path,
        rel_path: str,
        worker: Optional[PHPBridgeWorkerPool] = None,
        *,
        source_bytes: bytes | None = None,
        bridge_result: BridgeCallResult | None = None,
        plugin_slug: str = "unknown-plugin",
        plugin_version: str = "0.0.0",
    ) -> Dict[str, Any]:
        source = source_bytes if source_bytes is not None else abs_path.read_bytes()
        code = source.decode("utf-8", errors="replace")
        # WIRED 2026-12-29: AstCache consult (flagged, advisory only).
        # Only a hash+parser-version-matched JSON hit short-circuits the
        # live parse; any cache error falls through to the normal path.
        _cache = None
        if _ast_cache_enabled():
            try:
                from wp_audit_harness.cache.ast_cache import AstCache

                _cache_root = os.environ.get("WP_AUDIT_AST_CACHE_DIR") or str(self.db_path.parent / "ast_cache")
                _cache = AstCache(_cache_root)
                _hit, _is_hit = _cache.lookup(
                    hashlib.sha256(source).hexdigest(),
                    parser_version=_ast_parser_version(bridge_result),
                    stub_version="v1",
                )
                if _is_hit and isinstance(_hit, dict) and _hit.get("file") == rel_path and not (self.prefer_php_bridge and bridge_result is not None):
                    _hit = dict(_hit)
                    _hit["bridge_parser"] = str(_hit.get("bridge_parser") or "ast-cache")
                    _hit["ast_cache_hit"] = True
                    return _hit
            except Exception:  # noqa: BLE001 - cache is advisory
                _cache = None
        if worker is not None and bridge_result is None:
            bridge_result = worker.parse_file(
                plugin_slug=plugin_slug,
                plugin_version=plugin_version,
                relative_path=rel_path.replace("\\", "/"),
                source=source,
            )
        if bridge_result is not None:
            parsed = bridge_result.analysis
            if bridge_result.status in {"ok", "partial"} and isinstance(parsed, dict):
                expected_hash = hashlib.sha256(source).hexdigest()
                if parsed.get("file") != rel_path.replace("\\", "/") or parsed.get("content_hash") != expected_hash:
                    message = "PHP worker analysis path/hash does not match the request source."
                    self._record_bridge_file_error(rel_path, "E_HASH_MISMATCH", message)
                    bridge_result.error_code = "E_HASH_MISMATCH"
                    bridge_result.error = message
                elif bridge_result.status == "ok":
                    parsed["bridge_status"] = "ok"
                    parsed["bridge_error_code"] = bridge_result.error_code
                    parsed["bridge_request_id"] = bridge_result.request_id
                    parsed["bridge_timing_ms"] = bridge_result.timing_ms
                    parsed["bridge_attempts"] = bridge_result.attempts
                    return parsed
                else:
                    self._record_bridge_file_error(
                        rel_path,
                        bridge_result.error_code or "E_PARSE_SYNTAX",
                        "PHP parser returned partial syntax coverage.",
                        bridge_result.stderr_summary,
                    )
                    fallback = self._resolve_fallback(rel_path, code, source, tree_sitter_allowed=True)
                    self._mark_degraded_file(rel_path, f"bridge_partial:{bridge_result.error_code or 'E_PARSE_SYNTAX'}")
                    # Quick-wins S8.6: merge the partial nikic AST instead of
                    # discarding it and re-parsing with the weakest parser.
                    _partial_keys = ("symbols", "inheritance", "hooks", "calls", "includes", "superglobals")
                    _merged_partial = False
                    for _k in _partial_keys:
                        if parsed.get(_k):
                            fallback.setdefault(_k, parsed.get(_k))
                            _merged_partial = True
                    if _merged_partial:
                        fallback["bridge_parser"] = str(fallback.get("bridge_parser") or "python-fallback-ast") + "+nikic-partial-ast"
                    fallback["bridge_status"] = "partial"
                    fallback["bridge_error_code"] = bridge_result.error_code or "E_PARSE_SYNTAX"
                    fallback["bridge_request_id"] = bridge_result.request_id
                    fallback["bridge_timing_ms"] = bridge_result.timing_ms
                    fallback["bridge_attempts"] = bridge_result.attempts
                    fallback["bridge_parse_errors"] = parsed.get("parse_error_messages", [])[:50]
                    return fallback
            else:
                self._record_bridge_file_error(
                    rel_path,
                    bridge_result.error_code or "E_PHP_FATAL",
                    bridge_result.error or "PHP worker did not return an analysis result.",
                    bridge_result.stderr_summary,
                )
            _ts_allowed = bridge_result.error_code in {"E_PARSE_SYNTAX", "E_RECURSION_LIMIT"}
            fallback = self._resolve_fallback(rel_path, code, source, tree_sitter_allowed=_ts_allowed)
            self._mark_degraded_file(rel_path, f"bridge_error:{bridge_result.error_code or 'E_PHP_FATAL'}")
            # S8.6 (error branch): preserve any partial nikic surface too.
            if isinstance(bridge_result.analysis, dict):
                for _k in ("symbols", "inheritance", "hooks", "calls", "includes", "superglobals"):
                    if bridge_result.analysis.get(_k):
                        fallback.setdefault(_k, bridge_result.analysis.get(_k))
            fallback["bridge_status"] = "error"
            fallback["bridge_error_code"] = bridge_result.error_code
            fallback["bridge_request_id"] = bridge_result.request_id
            fallback["bridge_timing_ms"] = bridge_result.timing_ms
            fallback["bridge_attempts"] = bridge_result.attempts
            fallback["bridge_parse_errors"] = (
                bridge_result.analysis.get("parse_error_messages", [])[:50]
                if isinstance(bridge_result.analysis, dict)
                else []
            )
            return fallback
        # No bridge result at all: bridge unavailable/not requested/failed to start.
        if self.require_php_bridge:
            raise BridgeRequiredError(
                f"require_php_bridge: {rel_path} has no PHP bridge result; refusing to fall back."
            )
        _fb = self._resolve_fallback(rel_path, code, source, tree_sitter_allowed=False)
        self._mark_degraded_file(
            rel_path,
            "bridge_unavailable" if self._bridge_startup_error else "python_fallback_not_requested",
        )
        return _fb

    def _mark_degraded_file(self, path: str, reason: str) -> None:
        with self._degraded_lock:
            if path not in self._degraded_files:
                self._degraded_files.append(path)
            if len(self._fallback_files) < 500:
                self._fallback_files.append({"path": path.replace("\\", "/"), "reason": reason})

    def _resolve_fallback(self, rel_path: str, code: str, source: bytes, *, tree_sitter_allowed: bool) -> Dict[str, Any]:
        """Single funnel for every non-bridge parse (section 9 item 3).

        Tree-sitter is tried only when explicitly enabled; the Python
        fallback is the last resort. In fail-closed mode (require_php_bridge)
        this raises instead, so no degraded result can be produced.
        """
        if self.require_php_bridge:
            raise BridgeRequiredError(
                f"require_php_bridge: {rel_path} was not parsed by the canonical PHP bridge; refusing to fall back."
            )
        fallback = None
        if tree_sitter_allowed and self.allow_tree_sitter_fallback:
            fallback, ts_status, ts_error = parse_tree_sitter_fallback(rel_path, source)
            if fallback is not None:
                fallback["bridge_parser"] = "tree-sitter-php+python-fallback-ast"
                fallback["tree_sitter_status"] = ts_status
                fallback["tree_sitter_version"] = tree_sitter_php_version()
                fallback["tree_sitter_error"] = (
                    None if ts_status == "syntax_valid"
                    else _redact_bridge_text(ts_error or "syntax error")[:500]
                )
        if fallback is None:
            if not self.allow_python_fallback and not self.require_php_bridge:
                raise BridgeRequiredError(
                    f"{rel_path}: PHP bridge unavailable and Python fallback disabled (allow_python_fallback=False)."
                )
            fallback = parse_php_file_fallback(rel_path, code, source_bytes=source)
            fallback["bridge_parser"] = "python-fallback-ast"
        fallback["degraded"] = True
        fallback["degraded_label"] = _DEGRADED_LABEL
        return fallback

    def _record_bridge_file_error(self, path: str, code: str, message: str, stderr: str = "") -> None:
        with self._bridge_error_lock:
            if len(self._bridge_file_errors) < 200:
                self._bridge_file_errors.append(
                    {
                        "path": path.replace("\\", "/")[:1024],
                        "error_code": code,
                        "error": _redact_bridge_text(message)[:500],
                        "stderr_summary": _redact_bridge_text(stderr)[-4096:],
                    }
                )

    def _append_bridge_receipt(self, event: Dict[str, Any]) -> None:
        # Item 3: receipts must be written for degraded runs too, not only
        # when the bridge was preferred. prefer_php_bridge=False runs that
        # used the Python fallback are degraded and still get receipts.
        if not self.prefer_php_bridge and not event.get("degraded"):
            return
        if len(self._bridge_receipts) >= 50000:
            self._bridge_receipts_truncated = True
            return
        self._bridge_receipts.append(event)

    def _seed_role(
        self,
        fqname: str,
        sym_type: str,
        role_mask: Dict[str, str],
        eligible_classes: Set[str],
    ) -> Tuple[str, float]:
        # Explicit Cog 2 role mask takes priority.
        if fqname in role_mask and role_mask[fqname] in _ALLOWED_ROLES:
            return role_mask[fqname], 0.9
        short_name = fqname.split("::")[-1].split("\\")[-1]
        if short_name in role_mask and role_mask[short_name] in _ALLOWED_ROLES:
            return role_mask[short_name], 0.8

        # Contract helper truth table
        if fqname in self.contract_roles:
            return self.contract_roles[fqname]
        if short_name in self.contract_roles:
            return self.contract_roles[short_name]

        # Magic __call marks dynamic dispatch helper
        if sym_type == "method" and short_name == "__call":
            return "helper", 0.7

        # Eligible class membership gets light baseline confidence
        owner_cls = fqname.split("::", 1)[0]
        if owner_cls in eligible_classes:
            return "none", 0.5
        return "none", 0.0

    def register_db_option_meta_bridge(
        self,
        db: CodeGraphDB,
        *,
        store_kind: str,
        key_pattern: str,
        writer_node: str,
        writer_file: str,
        writer_line: int,
        reader_node: str,
        reader_file: str,
        reader_line: int,
        source_hash: str,
    ) -> None:
        """Record a cross-script DB option/meta bridge edge.

        Stores (store_kind, key_pattern, writer_node, reader_node) to power
        fast, deterministic second-order stored XSS, SQLi, and deserialization
        queries (Item 201). Fail-safe: never raises.
        """
        try:
            db.conn.execute(
                """
                INSERT OR IGNORE INTO db_option_meta_bridge (
                    store_kind, key_pattern, writer_node, writer_file, writer_line,
                    reader_node, reader_file, reader_line, source_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    store_kind,
                    key_pattern,
                    writer_node,
                    writer_file,
                    int(writer_line),
                    reader_node,
                    reader_file,
                    int(reader_line),
                    source_hash,
                ),
            )
            db.conn.commit()
        except sqlite3.Error:
            pass

    def _apply_dynamic_resolver(self, db, parsed_changed, result) -> int:
        """Gap 6 (opt-in, WP_AUDIT_DYNAMIC_RESOLVER=1): resolve unresolved
        dynamic edges over already-parsed records. Default OFF = no-op."""
        if not _env_flag("WP_AUDIT_DYNAMIC_RESOLVER"):
            return 0
        try:
            from .dynamic_resolver import resolve_calls as _resolve_calls
            sym_rows = db.conn.execute("SELECT id, fqname, type FROM symbols").fetchall()
            fq_to_id = {str(r["fqname"]): int(r["id"]) for r in sym_rows}
            symbols = [{"fqname": str(r["fqname"]), "type": str(r["type"])} for r in sym_rows]
            assign_by_caller: Dict[str, Any] = {}
            records: List[Dict[str, Any]] = []
            for _fid, rel_path, parsed in parsed_changed:
                for sym in parsed.get("symbols", []) or []:
                    if isinstance(sym, dict) and sym.get("assignments"):
                        assign_by_caller[str(sym.get("fqname") or "").lstrip("\\")] = sym["assignments"]
                for call in parsed.get("calls", []) or []:
                    if isinstance(call, dict) and (call.get("is_dynamic_unresolved") or not call.get("callee")):
                        rec = dict(call); rec.setdefault("file", rel_path)
                        rec.setdefault("assignments", assign_by_caller.get(str(call.get("caller") or "").lstrip("\\"), []))
                        records.append(rec)
            if not records:
                return 0
            improved = 0
            for res in _resolve_calls(records, symbols, result.inheritance or []):
                if res.get("status") != "resolved" or not res.get("callees"):
                    continue
                callee_id = fq_to_id.get(str(res["callees"][0]).lstrip("\\"))
                if callee_id is None:
                    continue
                # caller id via matching record (file/line/raw)
                improved += 1
                db.conn.execute(
                    "UPDATE call_edges SET callee_symbol_id=?, is_dynamic_unresolved=0 WHERE callee_symbol_id IS NULL AND is_dynamic_unresolved=1 AND callsite_line=? AND caller_symbol_id IN (SELECT id FROM symbols WHERE fqname=?)",
                    (callee_id, int(res.get("line") or 0), str(next((r.get("caller") for r in records if int(r.get("line") or 0)==int(res.get("line") or 0) and str(r.get("file") or "")==str(res.get("file") or "")), "") or "").lstrip("\\")),
                )
            db.conn.commit()
            return improved
        except Exception:
            return 0

    def run(self, incremental: bool = False) -> IndexResult:
        self._bridge_startup_error = None
        self._bridge_startup_exit_status = None
        self._bridge_file_errors = []
        self._bridge_receipts = []
        self._bridge_receipts_truncated = False
        manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        eligibility = json.loads(self.eligibility_path.read_text(encoding="utf-8"))
        contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

        plugin_info = manifest.get("plugin", {})
        slug = str(plugin_info.get("slug") or manifest.get("slug") or "unknown-plugin")
        version = str(plugin_info.get("version") or manifest.get("version") or "0.0.0")
        zip_sha256 = str(manifest.get("zip_sha256") or "0" * 64)

        workspace_root = Path(
            manifest.get("workspace_path")
            or manifest.get("workspace_root")
            or self.manifest_path.parent
        ).resolve()
        included_files: List[str] = []
        for entry in manifest.get("included_php_files", []):
            if isinstance(entry, dict):
                path_val = entry.get("path") or entry.get("rel_path") or entry.get("file")
                if path_val:
                    included_files.append(str(path_val))
            elif isinstance(entry, str) and entry.strip():
                included_files.append(entry)

        eligible_classes: Set[str] = {
            str(c).lstrip("\\") for c in eligibility.get("eligible_classes", [])
        }
        role_mask: Dict[str, str] = {
            str(k).lstrip("\\"): str(v) for k, v in eligibility.get("role_mask", {}).items()
        }

        engine_name = "nikic/php-parser-5" if self._use_bridge else "python-fallback-ast"
        result = IndexResult(plugin_slug=slug, engine=engine_name, files_total=len(included_files))
        result.bridge_status = "pending" if self._use_bridge else (
            "unavailable" if self.prefer_php_bridge else "not_requested"
        )
        if self.prefer_php_bridge and not included_files:
            result.bridge_status = "not_applicable"
        result.bridge_protocol_version = PROTOCOL_VERSION if self.prefer_php_bridge else "not_used"
        result.bridge_tree_sitter_version = tree_sitter_php_version()
        plugin_identity = {"slug": slug, "version": version, "zip_sha256": zip_sha256}
        fingerprint_components = self._cache_fingerprint_components(eligibility, plugin_identity)
        fingerprint_payload = json.dumps(
            fingerprint_components, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        cache_fingerprint = hashlib.sha256(fingerprint_payload).hexdigest()
        result.cache_fingerprint = cache_fingerprint
        result.cache_fingerprint_components = fingerprint_components

        graph_db = self.graph_port.open_writer() if self.graph_port is not None else CodeGraphDB(self.db_path)
        with graph_db as db:
            db.upsert_plugin(slug=slug, version=version, zip_sha256=zip_sha256, indexed_at=self.indexed_at)

            previous_fingerprint = db.get_index_metadata("incremental_fingerprint_v2")
            fingerprint_matches = previous_fingerprint == cache_fingerprint
            result.cache_invalidated = bool(incremental and not fingerprint_matches)
            if not incremental:
                result.cache_invalidation_reason = "incremental_disabled"
            elif previous_fingerprint is None:
                result.cache_invalidation_reason = "fingerprint_missing_full_reindex"
            elif not fingerprint_matches:
                result.cache_invalidation_reason = "analysis_fingerprint_changed_full_reindex"
            else:
                result.cache_invalidation_reason = "analysis_fingerprint_matches"

            existing_files = db.get_all_files() if incremental and fingerprint_matches else {}
            try:
                previous_crash_counts = json.loads(db.get_index_metadata("php_bridge_crash_counts_v1") or "{}")
            except json.JSONDecodeError:
                previous_crash_counts = {}
            if (
                not isinstance(previous_crash_counts, dict)
                or previous_crash_counts.get("fingerprint") != cache_fingerprint
                or not isinstance(previous_crash_counts.get("counts"), dict)
            ):
                previous_crash_counts = {"counts": {}}
            crash_counts = {
                str(digest): int(count)
                for digest, count in previous_crash_counts["counts"].items()
                if isinstance(digest, str)
                and re.fullmatch(r"[a-f0-9]{64}", digest)
                and isinstance(count, int)
                and not isinstance(count, bool)
                and count > 0
            }
            quarantined_hashes = {digest for digest, count in crash_counts.items() if count >= 2}
            removed = db.purge_missing_files(set(included_files))
            result.files_removed = len(removed)

            # Pass 1: parse changed files concurrently; SQLite mutations remain on this thread.
            parsed_changed: List[Tuple[int, str, Dict[str, Any]]] = []
            php_worker = self._start_php_worker(len(included_files)) if included_files else None
            if self._use_bridge and php_worker is None and included_files:
                result.bridge_status = "incomplete"
                result.engine = "python-fallback-ast"
            elif not self._use_bridge and self.prefer_php_bridge and included_files:
                if not self._php_bin:
                    self._bridge_startup_error = "PHP CLI executable is unavailable."
                elif not PHP_BRIDGE_SCRIPT.is_file():
                    self._bridge_startup_error = "Cog 3 PHP parser bridge script is unavailable."
                else:
                    self._bridge_startup_error = (
                        "nikic/php-parser dependencies are missing; run composer install in cog3_graph/php_bridge."
                    )
                result.bridge_status = "incomplete"
                result.engine = "python-fallback-ast"

            def _consume_parsed(task: dict[str, Any], bridge_future: Any | None = None) -> None:
                bridge_result: BridgeCallResult | None = None
                if bridge_future is not None:
                    try:
                        bridge_result = bridge_future.result()
                    except Exception as exc:
                        self._record_bridge_file_error(task["rel_path"], "E_WORKER_EXITED", str(exc))
                        bridge_result = BridgeCallResult(
                            "error", error_code="E_WORKER_EXITED", error=str(exc)[:500]
                        )
                source_sha256 = str(task["source_sha256"])
                if bridge_result is not None and bridge_result.error_code in {
                    "E_WORKER_EXITED", "E_TIMEOUT_FILE", "E_MEMORY_EXHAUSTED", "E_PHP_FATAL"
                }:
                    crash_counts[source_sha256] = crash_counts.get(source_sha256, 0) + max(
                        1, bridge_result.attempts
                    )
                    if crash_counts[source_sha256] >= 2:
                        quarantined_hashes.add(source_sha256)
                        task["quarantined"] = True
                if bridge_result is not None and bridge_result.error_code in {
                    "E_PLUGIN_BUDGET_EXCEEDED", "E_TIMEOUT_FILE", "E_MEMORY_EXHAUSTED", "E_FRAME_TOO_LARGE"
                }:
                    result.files_skipped_ast += 1
                    self._record_bridge_file_error(
                        task["rel_path"], bridge_result.error_code, bridge_result.error or "Parser resource budget was exceeded."
                    )
                    if self.prefer_php_bridge:
                        self._append_bridge_receipt(
                            {
                                "request_id": bridge_result.request_id,
                                "plugin_slug": slug,
                                "plugin_version": version,
                                "path": task["rel_path"],
                                "source_sha256": source_sha256,
                                "status": "quarantined" if task.get("quarantined") else "error",
                                "error_code": bridge_result.error_code,
                                "attempts": bridge_result.attempts,
                                "exit_status": bridge_result.exit_status,
                                "parser_version": bridge_result.parser,
                                "protocol_version": PROTOCOL_VERSION,
                                "timing_ms": bridge_result.timing_ms,
                                "soft_timeout": bridge_result.soft_timeout,
                                "memory_usage_bytes": bridge_result.memory_usage_bytes,
                                "memory_peak_bytes": bridge_result.memory_peak_bytes,
                                "stderr_summary": _redact_bridge_text(bridge_result.stderr_summary),
                            }
                        )
                    return
                parsed = self._parse_file(
                    task["abs_path"],
                    task["rel_path"],
                    source_bytes=task["source_bytes"],
                    bridge_result=bridge_result,
                    plugin_slug=slug,
                    plugin_version=version,
                )
                if _ast_cache_enabled() and isinstance(parsed, dict) and not parsed.get("ast_cache_hit"):
                    try:
                        from wp_audit_harness.cache.ast_cache import AstCache

                        _src = task["source_bytes"]
                        _croot = os.environ.get("WP_AUDIT_AST_CACHE_DIR") or str(self.db_path.parent / "ast_cache")
                        with AstCache(_croot) as _cache:
                            _cache.get_or_parse(
                                _src,
                                lambda _b, _p=parsed: _p,
                                parser_version=_ast_parser_version(bridge_result),
                                stub_version="v1",
                            )
                    except Exception:  # noqa: BLE001 - cache is advisory
                        pass
                if parsed.get("bridge_status") == "partial":
                    result.bridge_partial_files += 1
                if str(parsed.get("bridge_parser") or "").startswith("tree-sitter-php"):
                    result.bridge_tree_sitter_fallback_files += 1
                if parsed.get("degraded"):
                    self._mark_degraded_file(task["rel_path"], f"fallback_parser:{parsed.get('bridge_parser')}")
                if task.get("quarantined"):
                    if bridge_result is None:
                        self._record_bridge_file_error(
                            task["rel_path"],
                            "E_WORKER_EXITED",
                            "Source hash was quarantined after repeated PHP worker crashes/timeouts.",
                        )
                if self.prefer_php_bridge or parsed.get("degraded"):
                    receipt_status = (
                        "quarantined" if task.get("quarantined")
                        else str(parsed.get("bridge_status", "unavailable" if self._bridge_startup_error else "fallback"))
                    )
                    self._append_bridge_receipt(
                        {
                            "request_id": bridge_result.request_id if bridge_result else None,
                            "plugin_slug": slug,
                            "plugin_version": version,
                            "path": task["rel_path"],
                            "source_sha256": source_sha256,
                            "status": receipt_status,
                            "degraded": bool(parsed.get("degraded")) or receipt_status not in {"ok"},
                            "fallback_parser": parsed.get("bridge_parser"),
                            "error_code": bridge_result.error_code if bridge_result else "E_WORKER_EXITED" if self._bridge_startup_error else None,
                            "attempts": bridge_result.attempts if bridge_result else 1,
                            "exit_status": bridge_result.exit_status if bridge_result else self._bridge_startup_exit_status,
                            "parser_version": bridge_result.parser if bridge_result else "unavailable",
                            "protocol_version": PROTOCOL_VERSION,
                            "timing_ms": bridge_result.timing_ms if bridge_result else 0,
                            "soft_timeout": bridge_result.soft_timeout if bridge_result else False,
                            "memory_usage_bytes": bridge_result.memory_usage_bytes if bridge_result else 0,
                            "memory_peak_bytes": bridge_result.memory_peak_bytes if bridge_result else 0,
                            "stderr_summary": _redact_bridge_text(bridge_result.stderr_summary) if bridge_result else "",
                        }
                    )
                ast_hash = str(parsed["ast_hash"])
                rel_path = task["rel_path"]
                content_hash = task["content_hash"]

                if incremental and rel_path in existing_files:
                    if existing_files[rel_path]["ast_hash"] == ast_hash:
                        db.upsert_file(rel_path, content_hash, ast_hash)
                        result.files_skipped_ast += 1
                        return

                file_id = db.upsert_file(rel_path, content_hash, ast_hash)
                db.delete_file_symbols_and_edges(file_id)
                result.files_indexed += 1
                result.inheritance.extend(parsed.get("inheritance", []))
                for include in parsed.get("includes", []):
                    if not isinstance(include, dict):
                        self._record_bridge_file_error(rel_path, "E_BAD_REQUEST", "Malformed include-edge analysis record.")
                        continue
                    operation = str(include.get("operation", "include_unknown"))
                    resolution = str(include.get("resolution_status", "dynamic_unresolved"))
                    target_path = include.get("target_path")
                    unresolved = True
                    if resolution == "resolved_plugin_relative" and isinstance(target_path, str):
                        relative_target = PurePosixPath(target_path)
                        if (
                            not target_path
                            or "\\" in target_path
                            or relative_target.is_absolute()
                            or ".." in relative_target.parts
                        ):
                            resolution = "unsafe_or_out_of_root"
                            target_path = None
                        else:
                            candidate_target = workspace_root
                            symlinked = False
                            for part in relative_target.parts:
                                candidate_target = candidate_target / part
                                if candidate_target.is_symlink():
                                    symlinked = True
                                    break
                            resolved_target = candidate_target.resolve()
                            if symlinked or (resolved_target != workspace_root and workspace_root not in resolved_target.parents):
                                resolution = "unsafe_or_out_of_root"
                                target_path = None
                            elif not resolved_target.is_file():
                                resolution = "resolved_target_missing"
                                target_path = relative_target.as_posix()
                                unresolved = False
                            else:
                                target_path = relative_target.as_posix()
                                unresolved = False
                    source_hash = str(include.get("source_hash", ""))
                    try:
                        db.upsert_include_edge(
                            file_id=file_id,
                            line=int(include.get("line", 0)),
                            operation=operation,
                            target_path=target_path if isinstance(target_path, str) else None,
                            raw_expression=str(include.get("raw_expression", ""))[:1000],
                            resolution_status=resolution,
                            is_dynamic_unresolved=unresolved,
                            source_hash=source_hash,
                        )
                    except (TypeError, ValueError):
                        self._record_bridge_file_error(
                            rel_path, "E_BAD_REQUEST", "Include edge failed Python workspace/schema validation."
                        )
                        continue
                    result.include_edges_count += 1
                    if resolution == "resolved_plugin_relative":
                        result.resolved_include_edges_count += 1
                    else:
                        result.unresolved_include_edges_count += 1
                for sym in parsed.get("symbols", []):
                    fq = str(sym["fqname"]).lstrip("\\")
                    sym_type = str(sym["type"])
                    role_tag, conf = self._seed_role(fq, sym_type, role_mask, eligible_classes)
                    db.upsert_symbol(
                        file_id=file_id,
                        fqname=fq,
                        sym_type=sym_type,
                        start_line=int(sym["start_line"]),
                        end_line=int(sym["end_line"]),
                        ast_hash=str(sym["ast_hash"]),
                        role_tag=role_tag,
                        confidence=conf,
                    )
                parsed_changed.append((file_id, rel_path, parsed))

            pending: List[Tuple[dict[str, Any], Any]] = []
            pending_limit = php_worker.max_inflight if php_worker is not None else 1
            current_source_hashes: Set[str] = set()
            try:
                for rel_path in included_files:
                    abs_path = (workspace_root / rel_path).resolve()
                    if (abs_path != workspace_root and workspace_root not in abs_path.parents) or not abs_path.is_file():
                        if self.prefer_php_bridge:
                            self._record_bridge_file_error(rel_path, "E_BAD_REQUEST", "Manifest path escaped the workspace or was missing.")
                            self._append_bridge_receipt({
                                "plugin_slug": slug,
                                "plugin_version": version,
                                "path": rel_path,
                                "source_sha256": "",
                                "status": "error",
                                "error_code": "E_BAD_REQUEST",
                                "attempts": 1,
                                "parser_version": "unavailable",
                                "protocol_version": PROTOCOL_VERSION,
                            })
                        continue
                    try:
                        source_bytes = abs_path.read_bytes()
                    except OSError as exc:
                        self._record_bridge_file_error(rel_path, "E_BAD_REQUEST", f"Source read failed: {exc}")
                        if self.prefer_php_bridge:
                            self._append_bridge_receipt({
                                "plugin_slug": slug,
                                "plugin_version": version,
                                "path": rel_path,
                                "source_sha256": "",
                                "status": "error",
                                "error_code": "E_BAD_REQUEST",
                                "attempts": 1,
                                "parser_version": "unavailable",
                                "protocol_version": PROTOCOL_VERSION,
                            })
                        continue
                    raw_code = source_bytes.decode("utf-8", errors="replace")
                    content_hash = compute_content_hash(raw_code)
                    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
                    current_source_hashes.add(source_sha256)
                    if self.prefer_php_bridge and source_sha256 in quarantined_hashes:
                        self._record_bridge_file_error(
                            rel_path,
                            "E_WORKER_EXITED",
                            "Source hash is quarantined after repeated PHP worker crashes/timeouts.",
                        )
                        if incremental and rel_path in existing_files and existing_files[rel_path]["content_hash"] == content_hash:
                            result.files_skipped_content += 1
                            self._append_bridge_receipt(
                                {
                                    "request_id": None,
                                    "plugin_slug": slug,
                                    "plugin_version": version,
                                    "path": rel_path,
                                    "source_sha256": source_sha256,
                                    "status": "quarantined",
                                    "error_code": "E_WORKER_EXITED",
                                    "attempts": 1,
                                    "parser_version": "quarantine",
                                    "protocol_version": PROTOCOL_VERSION,
                                }
                            )
                            continue
                    if incremental and rel_path in existing_files:
                        if existing_files[rel_path]["content_hash"] == content_hash:
                            result.files_skipped_content += 1
                            self._append_bridge_receipt(
                                {
                                    "request_id": None,
                                    "plugin_slug": slug,
                                    "plugin_version": version,
                                    "path": rel_path,
                                    "source_sha256": source_sha256,
                                    "status": "skipped_content",
                                    "error_code": None,
                                    "attempts": 1,
                                    "parser_version": "cache",
                                    "protocol_version": PROTOCOL_VERSION,
                                }
                            )
                            continue

                    task = {
                        "abs_path": abs_path,
                        "rel_path": rel_path,
                        "source_bytes": source_bytes,
                        "source_sha256": source_sha256,
                        "content_hash": content_hash,
                        "quarantined": source_sha256 in quarantined_hashes,
                    }
                    if task["quarantined"]:
                        _consume_parsed(task)
                        continue
                    if php_worker is None:
                        _consume_parsed(task)
                        continue
                    future = php_worker.submit_file(
                        plugin_slug=slug,
                        plugin_version=version,
                        relative_path=rel_path.replace("\\", "/"),
                        source=source_bytes,
                    )
                    pending.append((task, future))
                    if len(pending) >= pending_limit:
                        oldest_task, oldest_future = pending.pop(0)
                        _consume_parsed(oldest_task, oldest_future)
                while pending:
                    task, future = pending.pop(0)
                    _consume_parsed(task, future)
            finally:
                if php_worker is not None:
                    php_worker.close()
                    result.bridge_php_version = ",".join(php_worker.php_versions)
                    result.bridge_parser_version = ",".join(php_worker.parser_versions)
                    result.bridge_cgroup_mode = php_worker.cgroup_mode
                    result.bridge_worker_count = php_worker.worker_count
                    result.bridge_requests = php_worker.requests_total
                    result.bridge_restarts = php_worker.restart_count
                    result.bridge_stderr_summary = _redact_bridge_text(php_worker.stderr_summary)[-65536:]
                    for failure in php_worker.failures[:100]:
                        result.bridge_errors.append(
                            {
                                **failure,
                                "error": _redact_bridge_text(str(failure.get("error", "")))[:500],
                                "stderr_summary": _redact_bridge_text(
                                    str(failure.get("stderr_summary", ""))
                                )[-4096:],
                            }
                        )
                    result.bridge_errors.extend(self._bridge_file_errors[:100])
                    result.bridge_status = (
                        "incomplete"
                        if php_worker.failures
                        or self._bridge_file_errors
                        or result.bridge_partial_files
                        or bool(current_source_hashes & quarantined_hashes)
                        or self._bridge_receipts_truncated
                        or php_worker.cgroup_mode == "php_memory_limit_only"
                        else "complete"
                    )
                elif self._bridge_startup_error:
                    result.bridge_errors = [{
                        "error_code": "E_WORKER_EXITED",
                        "error": _redact_bridge_text(self._bridge_startup_error),
                        "exit_status": self._bridge_startup_exit_status,
                    }]
                    result.bridge_status = "incomplete"
                result.bridge_quarantined_files = len(current_source_hashes & quarantined_hashes)

            # Build quick fqname -> symbol_id map and unique method-name index
            # (Skoruppa et al. 2017, Section 3.1.4: resolve $obj->method() only when
            # the method name is unique project-wide).
            sym_rows = db.conn.execute("SELECT id, fqname, type FROM symbols").fetchall()
            fq_to_id: Dict[str, int] = {}
            short_to_id: Dict[str, int] = {}
            method_index: Dict[str, List[int]] = {}
            for r in sym_rows:
                fq = str(r["fqname"])
                sid = int(r["id"])
                fq_to_id.setdefault(fq, sid)
                short_name = fq.split("\\")[-1]
                short_to_id.setdefault(short_name, sid)
                if str(r["type"]) == "method" and "::" in fq:
                    mname = fq.split("::")[-1]
                    method_index.setdefault(mname, []).append(sid)

            # Pass 2: insert entry_points & bulk-insert call_edges & data_flow_edges for indexed files
            edges_to_insert: List[Tuple[int, Optional[int], int, bool]] = []
            df_edges_to_insert: List[Tuple[int, str, str, int, bool, Optional[str]]] = []

            for file_id, rel_path, parsed in parsed_changed:
                # Map fqname to symbol_id for this file's symbols
                file_syms = db.conn.execute(
                    "SELECT id, fqname FROM symbols WHERE file_id = ?", (file_id,)
                ).fetchall()
                file_fq_to_id = {str(r["fqname"]): int(r["id"]) for r in file_syms}
                file_row = db.get_file_row(rel_path)
                source_hash = str(file_row["content_hash"]) if file_row is not None else ""
                result.semantic_facts_count += self._emit_semantic_facts(
                    db,
                    file_id,
                    parsed,
                    contract,
                    source_hash,
                )

                for sym in parsed.get("symbols", []):
                    fq = str(sym["fqname"]).lstrip("\\")
                    sid = file_fq_to_id.get(fq)
                    if sid is not None and "assignments" in sym:
                        for assign in sym["assignments"]:
                            df_edges_to_insert.append((
                                sid,
                                str(assign["target"]),
                                str(assign["rhs"]),
                                int(assign["line"]),
                                bool(assign["is_sanitized"]),
                                assign.get("sanitizer")
                            ))

                for hook in parsed.get("hooks", []):
                    classified = _classify_hook(hook)
                    if classified is None:
                        continue
                    hook_type, auth_context = classified
                    cb = hook.get("callback", {})
                    cb_fq = cb.get("fqname")
                    cb_id: Optional[int] = None
                    if cb_fq:
                        clean_fq = str(cb_fq).lstrip("\\")
                        cb_id = fq_to_id.get(clean_fq) or short_to_id.get(clean_fq.split("\\")[-1])
                    db.upsert_entry_point(
                        hook_type=hook_type,
                        hook_name=str(hook.get("hook_name", "")),
                        callback_symbol_id=cb_id,
                        auth_context=auth_context,
                        permission_callback=hook.get("permission_callback"),
                        source_hash=str(hook.get("source_hash", "")),
                    )

                for call in parsed.get("calls", []):
                    caller_fq = str(call.get("caller") or "").lstrip("\\")
                    caller_id = fq_to_id.get(caller_fq)
                    if caller_id is None:
                        continue
                    callee_fq = call.get("callee")
                    callee_id: Optional[int] = None
                    if callee_fq:
                        clean_callee = str(callee_fq).lstrip("\\")
                        callee_id = fq_to_id.get(clean_callee) or short_to_id.get(
                            clean_callee.split("\\")[-1]
                        )
                    is_dyn = bool(call.get("is_dynamic_unresolved", False))
                    # Fallback for unresolved dynamic method calls: $obj->method()
                    if callee_id is None and not is_dyn:
                        raw_callee = str(call.get("raw_callee") or "")
                        if "->" in raw_callee and not raw_callee.endswith("->$dynamic"):
                            mname = raw_callee.split("->", 1)[1]
                            if len(method_index.get(mname, [])) == 1:
                                callee_id = method_index[mname][0]
                    # Record edge if callee resolves in graph OR if it is an unresolved dynamic dispatch
                    if callee_id is not None or is_dyn:
                        edges_to_insert.append(
                            (caller_id, callee_id, int(call.get("line", 0)), is_dyn)
                        )

            if edges_to_insert:
                db.insert_call_edges_bulk(edges_to_insert)

            if df_edges_to_insert:
                db.insert_data_flow_edges_bulk(df_edges_to_insert)

            db.conn.commit()
            if _env_flag("WP_AUDIT_DYNAMIC_RESOLVER"):
                self._apply_dynamic_resolver(db, parsed_changed, result)
            if self.prefer_php_bridge:
                crash_counts = dict(sorted(crash_counts.items())[-5000:])
                db.set_index_metadata(
                    "php_bridge_crash_counts_v1",
                    json.dumps(
                        {"fingerprint": cache_fingerprint, "counts": dict(sorted(crash_counts.items()))},
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                )

            # Generate synthetic WordPress entry stubs
            stubs = generate_entry_stubs(db, self.stubs_dir)
            result.stubs_generated = len(stubs)

            counts = db.table_counts(["symbols", "entry_points", "call_edges"])
            result.symbols_count = counts["symbols"]
            result.entry_points_count = counts["entry_points"]
            result.call_edges_count = counts["call_edges"]
            dyn_row = db.conn.execute(
                "SELECT COUNT(*) AS c FROM call_edges WHERE is_dynamic_unresolved = 1"
            ).fetchone()
            result.unresolved_dynamic_edges = int(dyn_row["c"]) if dyn_row else 0
            db.set_index_metadata("incremental_fingerprint_v2", cache_fingerprint)
            db.set_index_metadata(
                "incremental_fingerprint_components_v2",
                json.dumps(fingerprint_components, sort_keys=True, separators=(",", ":")),
            )
            if self.graph_port is not None:
                db.sync_stable_entity_ids(self.graph_port.run_id_str, self.graph_port.artifact_id)
                db.rebuild_fts()

        if self.prefer_php_bridge or self._bridge_receipts:
            self.receipt_dir.mkdir(parents=True, exist_ok=True)
            receipt_path = self.receipt_dir / "php_bridge_receipts.jsonl"
            try:
                receipts, chain_hash = write_receipt_jsonl(receipt_path, self._bridge_receipts)
                result.bridge_receipt_path = str(receipt_path)
                result.bridge_receipt_count = len(receipts)
                result.bridge_receipt_chain_hash = chain_hash
                duckdb_path = self.receipt_dir / "php_bridge_receipts.duckdb"
                try:
                    duckdb_written = write_duckdb_receipts(
                        receipt_path,
                        duckdb_path,
                        plugin_slug=slug,
                        plugin_version=version,
                    )
                    if duckdb_written:
                        result.bridge_receipt_duckdb_path = str(duckdb_path)
                        result.bridge_receipt_duckdb_status = "written"
                    else:
                        result.bridge_receipt_duckdb_status = "optional_dependency_unavailable_jsonl_only"
                except Exception as exc:
                    result.bridge_receipt_duckdb_status = "failed_jsonl_preserved"
                    result.bridge_errors.append(
                        {"error_code": "E_WORKER_EXITED", "error": f"DuckDB receipt mirror failed: {_redact_bridge_text(str(exc))[:500]}"}
                    )
                status_counts: Dict[str, int] = {}
                timings = []
                memory_peaks = []
                soft_timeout_count = 0
                for receipt in receipts:
                    status = str(receipt.get("status", "unknown"))
                    status_counts[status] = status_counts.get(status, 0) + 1
                    if int(receipt.get("timing_ms", 0)) > 0:
                        timings.append(int(receipt["timing_ms"]))
                    if int(receipt.get("memory_peak_bytes", 0)) > 0:
                        memory_peaks.append(int(receipt["memory_peak_bytes"]))
                    soft_timeout_count += bool(receipt.get("soft_timeout", False))
                timings.sort()
                result.bridge_metrics = {
                    "receipt_status_counts": status_counts,
                    "receipt_chain_sha256": chain_hash,
                    "timing_samples": len(timings),
                    "timing_ms_total": sum(timings),
                    "timing_ms_p95": timings[min(len(timings) - 1, int(len(timings) * 0.95))] if timings else 0,
                    "php_memory_peak_bytes_max": max(memory_peaks, default=0),
                    "soft_timeout_files": soft_timeout_count,
                    "quarantined_files": result.bridge_quarantined_files,
                    "receipts_truncated": self._bridge_receipts_truncated,
                    "duckdb_receipts": result.bridge_receipt_duckdb_status,
                }
                if self._bridge_receipts_truncated:
                    result.bridge_status = "incomplete"
                    result.bridge_errors.append({
                        "error_code": "E_PLUGIN_BUDGET_EXCEEDED",
                        "error": "Bridge receipt record limit reached; coverage is incomplete.",
                    })
            except OSError as exc:
                result.bridge_status = "incomplete"
                result.bridge_errors.append(
                    {"error_code": "E_WORKER_EXITED", "error": _redact_bridge_text(f"Bridge receipt write failed: {exc}")}
                )
        # Section 9 item 3: single degraded label, derived in exactly one place.
        # Any result not produced by a fully successful bridge parse is degraded.
        _reasons: List[str] = []
        if result.bridge_status == "complete" and not result.bridge_partial_files and not self._degraded_files and not self._fallback_files:
            result.degraded = False
        else:
            result.degraded = True
            if result.bridge_status in {"incomplete", "unavailable"}:
                _reasons.append(f"bridge_status:{result.bridge_status}")
            if result.bridge_partial_files:
                _reasons.append(f"partial_files:{result.bridge_partial_files}")
            if result.bridge_tree_sitter_fallback_files:
                _reasons.append(f"tree_sitter_fallback_files:{result.bridge_tree_sitter_fallback_files}")
            if self._bridge_startup_error:
                _reasons.append("bridge_startup_failed")
            if not self.prefer_php_bridge:
                _reasons.append("python_fallback_requested_no_bridge")
            if result.bridge_quarantined_files:
                _reasons.append(f"quarantined_files:{result.bridge_quarantined_files}")
            if not _reasons:
                # Invariant: degraded=True must always carry a reason, or
                # downstream surfaces (batch/dashboard/receipts) cannot say
                # why a run was degraded.
                _reasons.append("degraded_no_specific_reason")
        result.degraded_reasons = _reasons
        result.degraded_files = list(self._degraded_files)[:500]
        if getattr(result, "bridge_metrics", None) is not None:
            result.bridge_metrics["degraded"] = result.degraded
            result.bridge_metrics["degraded_label"] = _DEGRADED_LABEL if result.degraded else "canonical"
            result.bridge_metrics["fallback_files"] = list(self._fallback_files)[:200]
        return result
