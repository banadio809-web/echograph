"""Optional PHPStan adapter; normalized diagnostics are corroborating witnesses only."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ..gates import canonicalize_path
from ..models import CandidatePath
from .opengrep_runner import run_with_tree_timeout


def _php_command(binary: str, args: list[str]) -> list[str]:
    """On Windows, Composer installs .bat shims that spawn a PHP child;
    subprocess timeout then kills the shim but not the child, which
    keeps the stdout pipe open and hangs the caller. Invoke PHP with
    the extensionless proxy script directly when present."""
    import pathlib as _pl
    import shutil as _sh
    php = _sh.which("php")
    if php and not binary.lower().endswith((".bat", ".cmd")):
        return [binary, *args]
    if binary.lower().endswith((".bat", ".cmd")):
        proxy = binary[:-4]
        if _pl.Path(proxy).is_file() and php:
            return [php, proxy, *args]
    return [binary, *args]


def parse_phpstan_json(data: dict[str, Any], *, workspace: Path) -> list[CandidatePath]:
    """Normalize PHPStan JSON diagnostics into per-file witness summaries.

    One witness per file (identifier histogram + first example per
    identifier), never one CandidatePath per diagnostic: missing WP
    stubs make level-0 PHPStan emit hundreds of ``function.notFound``
    rows for routine WP calls, which drowned counts and evidence.
    The full diagnostic text stays in the raw report; witnesses
    remain corroboration only.
    """
    root = Path(workspace).resolve()
    files = data.get("files", {})
    if not isinstance(files, dict):
        return []
    witnesses: list[CandidatePath] = []
    for raw_path, file_data in sorted(files.items()):
        if not isinstance(file_data, dict):
            continue
        path = Path(str(raw_path))
        if not path.is_absolute():
            path = root / path
        try:
            relative = canonicalize_path(path.resolve().relative_to(root).as_posix())
        except (OSError, ValueError):
            continue
        messages = file_data.get("messages", [])
        if not isinstance(messages, list) or not messages:
            continue
        counts: dict[str, int] = {}
        examples: dict[str, tuple[int, str]] = {}
        total = 0
        for item in messages:
            if not isinstance(item, dict):
                continue
            total += 1
            identifier = str(item.get("identifier", "")) or "phpstan_diagnostic"
            counts[identifier] = counts.get(identifier, 0) + 1
            if identifier not in examples:
                examples[identifier] = (max(1, int(item.get("line", 1) or 1)), str(item.get("message", "")))
        if total == 0:
            continue
        first_identifier = min(examples, key=lambda k: examples[k][0])
        first_line, first_message = examples[first_identifier]
        candidate_id = hashlib.sha256(
            f"phpstan\0{relative}\0{counts}".encode("utf-8")
        ).hexdigest()[:24]
        witnesses.append(
            CandidatePath(
                id=f"phpstan_{candidate_id}",
                class_id="type_witness",
                engine="phpstan",
                canonical_file=relative,
                line=first_line,
                source_node="static_type_analysis",
                intermediates=[],
                sink_node=first_identifier,
                snippet=first_message,
                context="",
                metadata={
                    "witness_kind": "phpstan_diagnostic_summary",
                    "identifier": first_identifier,
                    "identifier_counts": dict(sorted(counts.items())),
                    "diagnostic_count": total,
                    "authoritative": False,
                },
            )
        )
    return witnesses

def run_phpstan(
    workspace: Path,
    *,
    stubs_dir: Path | None = None,
    rel_files: list[str] | None = None,
    timeout_s: int = 120,
) -> tuple[list[CandidatePath], list[str]]:
    """Run PHPStan with a generated config that never loads plugin-controlled config."""
    warnings: list[str] = []
    binary = shutil.which("phpstan") or shutil.which("phpstan.phar")
    if not binary:
        return [], ["PHPStan binary not found on PATH; type witness unavailable (no safety conclusion)."]

    root = Path(workspace).resolve()
    targets: list[str]
    if rel_files is None:
        targets = [str(root)]
    else:
        targets = []
        for rel_path in rel_files:
            path = Path(rel_path)
            if path.is_absolute() or any(part == ".." for part in str(rel_path).replace("\\", "/").split("/")):
                raise ValueError(f"Changed file path must be workspace-relative: {rel_path!r}")
            candidate = root / path
            if candidate.is_symlink():
                raise ValueError(f"Symlink changed file is not allowed: {rel_path!r}")
            resolved = candidate.resolve()
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise ValueError(f"Changed file escapes workspace: {rel_path!r}") from exc
            if resolved.is_file():
                targets.append(str(resolved))
        targets = sorted(set(targets))
        if not targets:
            return [], ["No existing changed files were available for PHPStan; witness coverage is incomplete."]

    try:
        with tempfile.TemporaryDirectory(prefix="cog4_phpstan_") as temp_dir:
            config_path = Path(temp_dir) / "phpstan.neon"
            config_lines = ["parameters:", "  level: 0"]
            stub_files = (
                sorted(path for path in stubs_dir.rglob("*.php") if path.is_file() and not path.is_symlink())
                if stubs_dir is not None and stubs_dir.is_dir()
                else []
            )
            if stub_files:
                config_lines.append("  scanFiles:")
                config_lines.extend(f"    - {json.dumps(str(path.resolve()))}" for path in stub_files)
            config_path.write_text("\n".join(config_lines) + "\n", encoding="utf-8")
            command = [
                binary,
                "analyse",
                f"--configuration={config_path}",
                "--error-format=json",
                "--no-progress",
                *targets,
            ]
            process = run_with_tree_timeout(
                command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout_s=timeout_s,
                check=False,
            )
            if isinstance(process.stdout, (bytes, bytearray)):
                process.stdout = process.stdout.decode("utf-8", errors="replace")
            if isinstance(process.stderr, (bytes, bytearray)):
                process.stderr = process.stderr.decode("utf-8", errors="replace")
        if not process.stdout.strip():
            return [], [f"PHPStan returned no JSON output (exit {process.returncode}); witness is unknown."]
        data = json.loads(process.stdout)
        if not isinstance(data, dict):
            return [], ["PHPStan output was not a JSON object; witness is unknown."]
        if process.returncode not in {0, 1}:
            warnings.append(f"PHPStan exited with status {process.returncode}; diagnostics may be incomplete.")
        return parse_phpstan_json(data, workspace=root), warnings
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        return [], [f"PHPStan runner failed; type witness is unknown: {exc}"]


__all__ = ["parse_phpstan_json", "run_phpstan"]