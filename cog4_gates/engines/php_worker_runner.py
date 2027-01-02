"""Bounded, version-checked adapter for the optional static PHP AST worker."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from cog4_gates.models import CandidatePath

_WORKER_ROOT = Path(__file__).resolve().parents[2] / "php_worker"
_WORKER_SCRIPT = _WORKER_ROOT / "worker.php"
_MANIFEST_PATH = _WORKER_ROOT / "manifest.json"
_AUTOLOAD_PATH = _WORKER_ROOT / "vendor" / "autoload.php"
_CONTRACT_VERSION = "1.0.0"
_WORKER_VERSION = "0.1.0"
_PARSER_VERSION = "5.3.0"
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_FINDINGS = 1000
_ALLOWED_TAINT_LABELS = {
    "sql_value", "sql_identifier", "xss_html", "xss_attribute", "xss_uri", "xss_js",
    "path", "object", "ssrf", "option_key", "redirect", "command",
}
_SUPPORTED_CLASSES = {
    "sql_injection", "xss", "arbitrary_options_update", "unserialize", "local_file_inclusion",
    "arbitrary_file_read", "arbitrary_file_write", "arbitrary_file_deletion", "ssrf",
    "open_redirect", "command_injection",
}


@dataclass
class PHPWorkerRun:
    candidates: list[CandidatePath] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    status: str = "incomplete"
    worker_version: str = _WORKER_VERSION
    dependency_version: str = "unknown"
    coverage: dict[str, Any] = field(default_factory=dict)
    hook_registrations: list[dict[str, Any]] = field(default_factory=list)
    filter_edges: list[dict[str, Any]] = field(default_factory=list)
    parse_errors: list[dict[str, Any]] = field(default_factory=list)
    response: dict[str, Any] = field(default_factory=dict)


def _read_manifest() -> dict[str, Any]:
    try:
        value = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def php_worker_version() -> str:
    manifest = _read_manifest()
    return str(manifest.get("worker_version", "unknown"))


def _incomplete_result(message: str, *, status: str = "incomplete") -> PHPWorkerRun:
    return PHPWorkerRun(
        status=status,
        worker_version=php_worker_version(),
        warnings=[message],
        coverage={"status": "incomplete", "reason": message},
    )


def _resolve_relative_file(workspace: Path, relative: Any) -> Path:
    if (
        not isinstance(relative, str)
        or not relative
        or "\\" in relative
        or PurePosixPath(relative).is_absolute()
        or ".." in PurePosixPath(relative).parts
    ):
        raise ValueError("PHP worker returned a non-relative or unsafe citation path.")
    root = workspace.resolve(strict=True)
    unresolved_target = root.joinpath(*PurePosixPath(relative).parts)
    if any(
        parent.is_symlink()
        for parent in (unresolved_target, *unresolved_target.parents)
        if parent == root or root in parent.parents
    ):
        raise ValueError("PHP worker citation must not traverse symlinked paths.")
    target = unresolved_target.resolve(strict=True)
    if target != root and root not in target.parents:
        raise ValueError("PHP worker citation resolves outside the plugin workspace.")
    if not target.is_file():
        raise ValueError("PHP worker citation does not identify a regular source file.")
    return target


def _validate_citation(workspace: Path, citation: Any) -> dict[str, Any]:
    if not isinstance(citation, dict):
        raise ValueError("PHP worker citation must be an object.")
    relative = citation.get("file")
    line = citation.get("line")
    source_line = citation.get("source_line")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        raise ValueError("PHP worker citation line must be a positive integer.")
    if not isinstance(source_line, str) or len(source_line) > 16384:
        raise ValueError("PHP worker citation source_line is missing or oversized.")
    target = _resolve_relative_file(workspace, relative)
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    if line > len(lines) or lines[line - 1] != source_line:
        raise ValueError("PHP worker citation does not match the cited source line.")
    return {**citation, "file": relative, "line": line, "source_line": source_line}


def _validate_response(
    workspace: Path, response: Any
) -> tuple[dict[str, Any], list[CandidatePath], list[dict[str, Any]]]:
    required = {
        "schema_version", "worker_version", "dependency_version", "status", "capabilities", "coverage",
        "findings", "hook_registrations", "filter_edges", "parse_errors", "warnings",
    }
    if not isinstance(response, dict) or set(response) != required:
        raise ValueError("PHP worker response fields do not match contract version 1.0.0.")
    if response["schema_version"] != _CONTRACT_VERSION:
        raise ValueError("PHP worker response schema_version is unsupported.")
    if response["worker_version"] != _WORKER_VERSION:
        raise ValueError("PHP worker version does not match the adapter's pinned contract.")
    if response["dependency_version"] != _PARSER_VERSION:
        raise ValueError("PHP worker dependency version does not match the pinned php-parser release.")
    if response["status"] not in {"complete", "incomplete", "error"}:
        raise ValueError("PHP worker response status is invalid.")
    if not isinstance(response["coverage"], dict):
        raise ValueError("PHP worker coverage must be an object.")
    for field_name in ("capabilities", "findings", "hook_registrations", "filter_edges", "parse_errors", "warnings"):
        if not isinstance(response[field_name], list):
            raise ValueError(f"PHP worker response {field_name} must be an array.")
    if len(response["findings"]) > _MAX_FINDINGS:
        raise ValueError("PHP worker exceeded the candidate limit.")
    if any(not isinstance(item, str) for item in response["warnings"]):
        raise ValueError("PHP worker warnings must be strings.")

    candidates: list[CandidatePath] = []
    seen_ids: set[str] = set()
    for index, finding in enumerate(response["findings"]):
        if not isinstance(finding, dict) or finding.get("authority") != "candidate_only":
            raise ValueError(f"PHP worker finding {index} is not marked candidate_only.")
        class_id = finding.get("class_id")
        source = finding.get("source")
        sink = finding.get("sink")
        labels = finding.get("taint_labels")
        if class_id not in _SUPPORTED_CLASSES or not isinstance(source, str) or not isinstance(sink, str):
            raise ValueError(f"PHP worker finding {index} has unsupported class or malformed source/sink fields.")
        if len(source) > 1000 or len(sink) > 4000:
            raise ValueError(f"PHP worker finding {index} has oversized source/sink evidence.")
        if not isinstance(labels, list) or not labels or any(label not in _ALLOWED_TAINT_LABELS for label in labels):
            raise ValueError(f"PHP worker finding {index} contains invalid taint labels.")
        citation = _validate_citation(workspace, finding.get("citation"))
        source_citations = finding.get("source_citations", [])
        if not isinstance(source_citations, list) or len(source_citations) > 8:
            raise ValueError(f"PHP worker finding {index} source citations are malformed.")
        verified_sources = [_validate_citation(workspace, item) for item in source_citations]
        if not verified_sources:
            raise ValueError(f"PHP worker finding {index} has no verified source citation.")
        raw_slice = finding.get("backward_slice")
        if not isinstance(raw_slice, dict) or raw_slice.get("status") not in {"complete", "incomplete"}:
            raise ValueError(f"PHP worker finding {index} backward slice is missing or malformed.")
        raw_slice_lines = raw_slice.get("lines")
        if not isinstance(raw_slice_lines, list) or len(raw_slice_lines) > 35:
            raise ValueError(f"PHP worker finding {index} backward slice exceeds its line limit.")
        verified_slice_lines = []
        for slice_line in raw_slice_lines:
            if not isinstance(slice_line, dict) or slice_line.get("role") not in {
                "signature", "sink", "dependency", "control", "continuation"
            }:
                raise ValueError(f"PHP worker finding {index} backward slice line is malformed.")
            verified_slice_lines.append(_validate_citation(workspace, slice_line))
        slice_reason = raw_slice.get("reason")
        if slice_reason is not None and (not isinstance(slice_reason, str) or len(slice_reason) > 200):
            raise ValueError(f"PHP worker finding {index} backward slice reason is malformed.")
        verified_slice = {
            "status": raw_slice["status"],
            "reason": slice_reason,
            "lines": verified_slice_lines,
        }
        transformations = finding.get("transformations", [])
        if not isinstance(transformations, list) or any(not isinstance(item, str) for item in transformations):
            raise ValueError(f"PHP worker finding {index} transformations are malformed.")
        entry_points = finding.get("entry_points", [])
        guards = finding.get("guards", [])
        if not isinstance(entry_points, list) or not isinstance(guards, list):
            raise ValueError(f"PHP worker finding {index} entry/guard evidence is malformed.")
        resolved_file = workspace.resolve(strict=True).joinpath(*PurePosixPath(citation["file"]).parts).resolve(strict=True)
        # Canonical paths must be workspace-relative POSIX (see ledger confinement check);
        # an absolute host path aborts the whole Cog 4 gate pass.
        canonical_file = resolved_file.relative_to(workspace.resolve(strict=True)).as_posix()
        content = "\0".join((citation["file"], str(citation["line"]), class_id, source, sink))
        candidate_id = "phpw_" + hashlib.sha256(content.encode("utf-8")).hexdigest()[:24]
        if candidate_id in seen_ids:
            continue
        seen_ids.add(candidate_id)
        hook = ""
        if entry_points and isinstance(entry_points[0], dict) and isinstance(entry_points[0].get("hook"), str):
            hook = entry_points[0]["hook"][:300]
        evidence = {
            "authority": "candidate_only",
            "worker_version": response["worker_version"],
            "dependency_version": response["dependency_version"],
            "taint_labels": labels,
            "transformations": transformations[:50],
            "entry_points": entry_points[:20],
            "guards": guards[:20],
            "sink_argument": finding.get("sink_argument"),
            "citation": citation,
            "source_citations": verified_sources,
            "backward_slice": verified_slice,
        }
        candidates.append(
            CandidatePath(
                id=candidate_id,
                class_id=class_id,
                engine="php_worker",
                canonical_file=canonical_file,
                line=citation["line"],
                source_node=source[:500],
                intermediates=[],
                sink_node=sink[:1000],
                snippet=citation["source_line"],
                hook=hook,
                metadata={"authority": "candidate_only", "php_worker_evidence": evidence},
            )
        )

    for name in ("hook_registrations", "filter_edges", "parse_errors"):
        if len(response[name]) > 5000:
            raise ValueError(f"PHP worker response {name} exceeded the contract limit.")
    for hook in response["hook_registrations"]:
        if not isinstance(hook, dict):
            raise ValueError("PHP worker hook registration entry is not an object.")
        _validate_citation(
            workspace,
            {"file": hook.get("file"), "line": hook.get("line"), "source_line": hook.get("citation")},
        )
    for edge in response["filter_edges"]:
        if not isinstance(edge, dict):
            raise ValueError("PHP worker filter edge entry is not an object.")
        _validate_citation(
            workspace,
            {"file": edge.get("file"), "line": edge.get("line"), "source_line": edge.get("source_line", "")},
        )
    parse_errors: list[dict[str, Any]] = []
    for error in response["parse_errors"]:
        if not isinstance(error, dict):
            raise ValueError("PHP worker parse error entry is not an object.")
        file_path = _resolve_relative_file(workspace, error.get("file"))
        line = error.get("line")
        message = error.get("message")
        if isinstance(line, bool) or not isinstance(line, int) or line < 0:
            raise ValueError("PHP worker parse error line is invalid.")
        if not isinstance(message, str) or len(message) > 500:
            raise ValueError("PHP worker parse error message is malformed.")
        parse_errors.append({"file": file_path.relative_to(workspace.resolve()).as_posix(), "line": line, "message": message})
    return response, candidates, parse_errors


def run_php_worker(
    workspace: Path,
    *,
    php_binary: str | None = None,
    timeout_seconds: int = 120,
) -> PHPWorkerRun:
    """Run the worker once for a plugin directory; malformed evidence remains incomplete."""
    root = Path(workspace).resolve()
    if not root.is_dir():
        return _incomplete_result("PHP worker workspace is not a directory.")
    php = php_binary or shutil.which("php")
    if not php:
        return _incomplete_result("PHP worker is requested but the PHP CLI is not installed.")
    manifest = _read_manifest()
    if (
        manifest.get("schema_version") != _CONTRACT_VERSION
        or manifest.get("worker_version") != _WORKER_VERSION
        or manifest.get("dependencies", {}).get("nikic/php-parser") != _PARSER_VERSION
    ):
        return _incomplete_result("PHP worker manifest does not match the pinned adapter contract.")
    if not _WORKER_SCRIPT.is_file() or not _AUTOLOAD_PATH.is_file():
        return _incomplete_result("PHP worker dependencies are not installed; run Composer in php_worker/.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 300:
        return _incomplete_result("PHP worker timeout must be between 1 and 300 seconds.")

    request = {"schema_version": _CONTRACT_VERSION, "plugin_root": str(root)}
    ini_path: Path | None = None
    try:
        required_extensions = ("ctype", "json", "tokenizer")
        extension_probe = subprocess.run(
            [
                str(php),
                "-n",
                "-r",
                "foreach (['ctype', 'json', 'tokenizer'] as $name) { if (!extension_loaded($name)) echo $name, PHP_EOL; }",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            check=False,
        )
        extensions_to_load = []
        if extension_probe.returncode == 0:
            extensions_to_load = [
                name
                for name in extension_probe.stdout.splitlines()
                if name in required_extensions
            ]
        allowed_paths = os.pathsep.join((root.as_posix(), _WORKER_ROOT.resolve().as_posix()))
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".ini",
            prefix=".php-worker-",
            dir=_WORKER_ROOT,
            delete=False,
        ) as ini_file:
            ini_path = Path(ini_file.name)
            extension_config = "".join(f"extension={name}\n" for name in extensions_to_load)
            ini_file.write(
                extension_config
                + f'open_basedir="{allowed_paths}"\n'
                "memory_limit=384M\n"
                "max_execution_time=0\n"
                "display_errors=0\n"
                "allow_url_fopen=0\n"
                "disable_functions=exec,shell_exec,system,passthru,proc_open,popen\n"
            )
        command = [str(php), "-c", str(ini_path), str(_WORKER_SCRIPT)]
        environment = os.environ.copy()
        environment["PHP_INI_SCAN_DIR"] = ""
        environment.pop("PHPRC", None)
        completed = subprocess.run(
            command,
            input=json.dumps(request, separators=(",", ":")).encode("utf-8"),
            capture_output=True,
            timeout=timeout_seconds,
            cwd=str(_WORKER_ROOT),
            env=environment,
            check=False,
        )
        completed.stdout = (completed.stdout or b"").decode("utf-8", errors="replace")
        completed.stderr = (completed.stderr or b"").decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return _incomplete_result(f"PHP worker exceeded its {timeout_seconds}-second timeout.")
    except OSError as exc:
        return _incomplete_result(f"PHP worker could not start: {exc}")
    finally:
        if ini_path is not None:
            ini_path.unlink(missing_ok=True)
    if len(completed.stdout.encode("utf-8", errors="replace")) > _MAX_RESPONSE_BYTES:
        return _incomplete_result("PHP worker response exceeded the configured output limit.")
    if completed.returncode != 0:
        detail = completed.stderr.strip()[:500] or f"worker exited with status {completed.returncode}"
        return _incomplete_result(f"PHP worker failed: {detail}")
    try:
        raw_response = json.loads(completed.stdout)
        response, candidates, parse_errors = _validate_response(root, raw_response)
    except (json.JSONDecodeError, OSError, ValueError, TypeError) as exc:
        return _incomplete_result(f"PHP worker response rejected: {exc}")

    warnings = [str(item)[:1000] for item in response["warnings"]]
    if response["status"] != "complete":
        warnings.append("PHP worker coverage is incomplete; absence of candidates is not evidence of safety.")
    return PHPWorkerRun(
        candidates=candidates,
        warnings=warnings,
        status=str(response["status"]),
        worker_version=str(response["worker_version"]),
        dependency_version=str(response["dependency_version"]),
        coverage=response["coverage"],
        hook_registrations=response["hook_registrations"],
        filter_edges=response["filter_edges"],
        parse_errors=parse_errors,
        response=response,
    )


__all__ = ["PHPWorkerRun", "php_worker_version", "run_php_worker"]