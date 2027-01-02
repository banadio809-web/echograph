"""Opengrep / Semgrep CLI adapter with bundled WordPress AST YAML rulepack."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..gates import canonicalize_path
from ..models import CandidatePath
from .builtin_scanner import ELIGIBILITY_ALIASES
import os as _os
import subprocess as _sp


def run_with_tree_timeout(command, *, timeout_s, capture_output=True, text=None, cwd=None, check=False):
    """Run *command* capturing output, enforcing a hard wall-clock timeout.

    On timeout the entire process tree is terminated (taskkill /T on
    Windows, SIGKILL to the process group elsewhere). Raises
    subprocess.TimeoutExpired like subprocess.run would.
    """
    # subprocess.Popen has no capture_output/check kwargs (those are
    # subprocess.run conveniences) -- translate them explicitly.
    kwargs = {}
    if capture_output:
        kwargs["stdout"] = _sp.PIPE
        kwargs["stderr"] = _sp.PIPE
    if text is not None:
        kwargs["text"] = text
    if cwd is not None:
        kwargs["cwd"] = cwd
    if _os.name == "nt":
        kwargs["creationflags"] = getattr(_sp, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    proc = _sp.Popen(command, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except _sp.TimeoutExpired:
        _kill_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=10)
        except _sp.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
        raise _sp.TimeoutExpired(command, timeout_s, output=stdout, stderr=stderr)
    result = _sp.CompletedProcess(command, proc.returncode, stdout, stderr)
    if check and result.returncode:
        raise _sp.CalledProcessError(result.returncode, command, output=stdout, stderr=stderr)
    return result


def _kill_tree(proc):
    try:
        if _os.name == "nt":
            _sp.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                capture_output=True,
                timeout=15,
            )
            return
        import signal as _signal
        try:
            _os.killpg(_os.getpgid(proc.pid), _signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

DEFAULT_RULEPACK = Path(__file__).resolve().parent.parent / "rules" / "wp_ast_rules.yaml"


def _make_candidate_id(engine: str, class_id: str, file_path: str, line: int, sink: str) -> str:
    raw = f"{engine}|{class_id}|{file_path}|{line}|{sink}"
    return f"cand_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"


def _infer_class_from_check(check_id: str, metadata: dict[str, Any]) -> str:
    meta_cls = metadata.get("cog4_class")
    if meta_cls:
        return str(meta_cls)
    low = check_id.lower()
    if "option" in low:
        return "arbitrary_options_update"
    if "lfi" in low or "include" in low:
        return "local_file_inclusion"
    if "privesc" in low or "wp-ajax-001" in low or "priv" in low:
        return "privilege_escalation"
    if "sql" in low:
        return "sql_injection"
    if "xss" in low:
        return "xss"
    if "unserialize" in low:
        return "unserialize"
    if "exec" in low or "command" in low:
        return "exec"
    return check_id or "unknown"


def parse_opengrep_json(
    payload: dict[str, Any],
    *,
    eligible_classes: set[str] | None = None,
    workspace: Path | None = None,
) -> list[CandidatePath]:
    """Parse Opengrep/Semgrep JSON output into normalized CandidatePath rows."""
    candidates: list[CandidatePath] = []
    for res in payload.get("results", []) or []:
        check_id = str(res.get("check_id") or "")
        extra = res.get("extra") or {}
        metadata = extra.get("metadata") or {}
        class_id = _infer_class_from_check(check_id, metadata)
        if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
            continue

        raw_path = str(res.get("path") or "")
        if workspace and raw_path:
            try:
                raw_path = str(Path(raw_path).relative_to(workspace))
            except ValueError:
                pass
        canon_file = canonicalize_path(raw_path)
        start = res.get("start") or {}
        line = int(start.get("line") or 0)
        snippet = str(extra.get("lines") or "").strip()
        message = str(extra.get("message") or check_id)

        source_node = str(metadata.get("source") or "unknown")
        intermediates: list[str] = []
        sink_node = snippet or message

        taint_trace = extra.get("dataflow_trace") or {}
        if isinstance(taint_trace, dict):
            src_block = taint_trace.get("taint_source")
            if isinstance(src_block, list) and len(src_block) >= 2:
                source_node = str(src_block[1][1]) if isinstance(src_block[1], list) and len(src_block[1]) >= 2 else str(src_block[1])
            ivars = taint_trace.get("intermediate_vars") or []
            for iv in ivars:
                if isinstance(iv, dict) and iv.get("content"):
                    intermediates.append(str(iv["content"]))

        cid = _make_candidate_id("opengrep", class_id, canon_file, line, sink_node)
        candidates.append(
            CandidatePath(
                id=cid,
                class_id=class_id,
                engine="opengrep",
                canonical_file=canon_file,
                line=line,
                source_node=source_node,
                intermediates=intermediates,
                sink_node=sink_node,
                snippet=snippet,
                context=snippet,
                metadata={"check_id": check_id, "message": message},
            )
        )
    return candidates


def parse_opengrep_sarif(
    payload: dict[str, Any],
    *,
    eligible_classes: set[str] | None = None,
    workspace: Path | None = None,
) -> list[CandidatePath]:
    """Normalize SARIF 2.1.0 results while keeping their raw bytes untouched elsewhere."""
    root = Path(workspace).resolve() if workspace is not None else None
    candidates: list[CandidatePath] = []
    for run in payload.get("runs", []) or []:
        tool = run.get("tool", {}).get("driver", {})
        rules = {str(rule.get("id", "")): rule for rule in tool.get("rules", [])}
        for result in run.get("results", []) or []:
            check_id = str(result.get("ruleId") or "")
            rule = rules.get(check_id, {})
            properties = dict(rule.get("properties") or {})
            properties.update(result.get("properties") or {})
            class_id = _infer_class_from_check(check_id, properties)
            if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
                continue
            locations = result.get("locations") or []
            physical = (locations[0].get("physicalLocation") or {}) if locations else {}
            artifact_uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
            if root is not None and artifact_uri:
                path = Path(artifact_uri)
                if not path.is_absolute():
                    path = root / path
                try:
                    artifact_uri = path.resolve().relative_to(root).as_posix()
                except (OSError, ValueError):
                    continue
            region = physical.get("region") or {}
            line = int(region.get("startLine") or 0)
            snippet = str((region.get("snippet") or {}).get("text") or "")
            message = str((result.get("message") or {}).get("text") or check_id)
            source_node = str(properties.get("source") or "unknown")
            intermediates: list[str] = []
            code_flows = result.get("codeFlows") or []
            if code_flows:
                thread_flows = code_flows[0].get("threadFlows") or []
                if thread_flows:
                    steps = thread_flows[0].get("locations") or []
                    labels = [
                        str(((step.get("location") or {}).get("message") or {}).get("text") or "")
                        for step in steps
                    ]
                    labels = [label for label in labels if label]
                    if labels:
                        source_node = labels[0]
                        intermediates = labels[1:-1]
            sink_node = message or snippet or check_id
            candidates.append(
                CandidatePath(
                    id=_make_candidate_id("opengrep", class_id, canonicalize_path(artifact_uri), line, sink_node),
                    class_id=class_id,
                    engine="opengrep",
                    canonical_file=canonicalize_path(artifact_uri),
                    line=line,
                    source_node=source_node,
                    intermediates=intermediates,
                    sink_node=sink_node,
                    snippet=snippet,
                    context=snippet,
                    metadata={"check_id": check_id, "message": message, "sarif": True},
                )
            )
    return candidates


def run_opengrep(
    workspace: Path,
    *,
    rulepack: Path | None = None,
    eligible_classes: set[str] | None = None,
    timeout_s: int = 120,
    rel_files: list[str] | None = None,
    raw_sarif_path: Path | None = None,
    enable_interfile: bool = False,
) -> tuple[list[CandidatePath], list[str]]:
    """Run Opengrep on the full workspace or an explicit set of changed files."""
    warnings: list[str] = []
    binary = shutil.which("opengrep") or shutil.which("semgrep")
    if not binary:
        warnings.append("Opengrep/Semgrep binary not found on PATH; skipping subprocess.")
        return ([], warnings)

    rules_file = rulepack or DEFAULT_RULEPACK
    if not rules_file.exists():
        warnings.append(f"Rulepack not found: {rules_file}")
        return ([], warnings)

    root = Path(workspace).resolve()
    if rel_files is None:
        # Pass explicit PHP files instead of the directory: semgrep's
        # directory walk does git-tracking + ignore-file discovery
        # (very slow on Windows, and wrong for staged workspaces).
        targets = sorted(
            str(p) for p in root.rglob("*.php")
            if p.is_file() and "vendor" not in p.parts
        )
        if not targets:
            # No PHP files: fall back to the workspace directory so the
            # full-sweep contract (engine invoked) still holds; semgrep
            # returns no findings for an empty tree.
            targets = [str(root)]
    else:
        targets = []
        for rel_path in rel_files:
            raw_path = Path(rel_path)
            raw_segments = str(rel_path).replace("\\", "/").split("/")
            if raw_path.is_absolute() or any(segment == ".." for segment in raw_segments):
                raise ValueError(f"Changed file path must be workspace-relative: {rel_path!r}")
            candidate_path = root / raw_path
            current = root
            for segment in raw_path.parts:
                if segment in {"", "."}:
                    continue
                current = current / segment
                if current.is_symlink():
                    raise ValueError(f"Symlink changed file is not allowed: {rel_path!r}")
            resolved = candidate_path.resolve()
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise ValueError(f"Changed file escapes workspace: {rel_path!r}") from exc
            if resolved.is_file():
                targets.append(resolved)
        targets = sorted(set(targets))
        if not targets:
            warnings.append("No existing changed files were available for Opengrep; no scan was performed.")
            return ([], warnings)

    try:
        command = [binary, "--config", str(rules_file), "--quiet", "--disable-version-check", "--metrics=off", "--max-target-bytes", "10000000"]
        if enable_interfile:
            command.append("--enable-interfile")
        if raw_sarif_path is None:
            command.append("--json")
        else:
            command.append("--sarif")
        command.extend(str(target) for target in targets)
        proc = run_with_tree_timeout(
            command,
            capture_output=True,
            text=raw_sarif_path is None,
            timeout_s=timeout_s,
            check=False,
        )
        raw_output = proc.stdout or (b"" if raw_sarif_path is not None else "")
        if raw_sarif_path is not None:
            stdout = raw_output.decode("utf-8", errors="replace").strip()
            if stdout:
                raw_sarif_path.parent.mkdir(parents=True, exist_ok=True)
                raw_sarif_path.write_bytes(raw_output)
            else:
                warnings.append("Opengrep returned no SARIF bytes; analyzer coverage is incomplete.")
        else:
            stdout = str(raw_output).strip()
        if not stdout:
            return ([], warnings)
        data = json.loads(stdout)
        parser = parse_opengrep_sarif if raw_sarif_path is not None else parse_opengrep_json
        return (
            parser(data, eligible_classes=eligible_classes, workspace=root),
            warnings,
        )
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        warnings.append(f"Opengrep/Semgrep runner failed: {exc}")
        return ([], warnings)
