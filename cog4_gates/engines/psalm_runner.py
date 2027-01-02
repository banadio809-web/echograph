"""Psalm 7 taint-analysis adapter for Cog 4.

Generates a ready-to-use `psalm.xml` configured over Cog 3's synthetic stubs,
optionally invokes Psalm via subprocess when installed, and parses Psalm
SARIF or JSON taint output into normalized CandidatePath rows.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from ..gates import canonicalize_path
from ..models import CandidatePath
from .builtin_scanner import ELIGIBILITY_ALIASES
from .opengrep_runner import run_with_tree_timeout
from .version_probe import probe_cli_version

PSALM_REQUIRED_MAJOR = 7

# Psalm issue types that carry no taint signal: missing WP stubs make
# undefined-symbol noise dominate SARIF runs (e.g. license-manager:
# 1,726 UndefinedFunction of 2,150 results). Single-sourced so the
# JSON and SARIF parsers can never drift apart again.
_PSALM_NOISE_TYPES = frozenset({
    "UndefinedFunction", "UndefinedClass", "UndefinedConstant",
    "UndefinedGlobalVariable", "UndefinedDocblockClass",
    "MixedAssignment", "MixedInferredReturnType", "MixedReturnStatement",
    "MissingParamType", "MissingReturnType", "UnusedVariable",
    "UnusedParam", "InvalidReturnStatement",
})


def _relativize_to_workspace(raw: str, workspace: Path | None, *, base_dir: Path | None = None) -> str:
    """Express ``raw`` relative to ``workspace`` when possible.

    Psalm SARIF emits artifact URIs relative to the report file's
    location (e.g. ``../../AppData/.../workspaces/<ws>/x.php``), so a
    bare ``Path(uri).relative_to(workspace)`` always fails; absolutize
    against the report dir (or CWD) first, then relativize. Paths that
    still escape the workspace are returned absolutized (never
    shredded) so gates/Cog5 fail loudly instead of citing ghosts.
    """
    if not raw or workspace is None:
        return raw
    p = Path(raw)
    if not p.is_absolute():
        # Psalm makes URIs relative to CWD, not the report file: the
        # report lives at <out>/cog4/analyzer_reports/ while Psalm's
        # CWD is the repo root, so ../../<abs-path-without-drive>
        # resolves correctly against CWD but not against report_dir.
        # Try CWD first, then base_dir; take whichever lands inside
        # the workspace (fall back to the CWD resolution verbatim).
        candidates = [Path.cwd() / p, (base_dir or Path.cwd()) / p]
        chosen = None
        wsr = Path(workspace).resolve()
        for cand in candidates:
            try:
                cr = cand.resolve()
            except OSError:
                continue
            try:
                cr.relative_to(wsr)
                chosen = cr
                break
            except ValueError:
                continue
        p = chosen if chosen is not None else candidates[0]
    try:
        p = p.resolve()
    except OSError:
        pass
    try:
        return p.relative_to(Path(workspace).resolve()).as_posix()
    except ValueError:
        return p.as_posix()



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

_PSALM_TYPE_TO_CLASS: dict[str, str] = {
    "TaintedSql": "sql_injection",
    "TaintedHtml": "xss",
    "TaintedTextWithTags": "xss",
    "TaintedInclude": "local_file_inclusion",
    "TaintedFile": "local_file_inclusion",
    "TaintedShell": "exec",
    "TaintedUnserialize": "unserialize",
    "TaintedOption": "arbitrary_options_update",
    "TaintedPrivilege": "privilege_escalation",
}


def _make_candidate_id(engine: str, class_id: str, file_path: str, line: int, sink: str) -> str:
    raw = f"{engine}|{class_id}|{file_path}|{line}|{sink}"
    return f"cand_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"


def _map_class_id(psalm_type: str, message: str) -> str:
    if psalm_type in _PSALM_TYPE_TO_CLASS:
        return _PSALM_TYPE_TO_CLASS[psalm_type]
    low = f"{psalm_type} {message}".lower()
    if "sql" in low:
        return "sql_injection"
    if "html" in low or "xss" in low:
        return "xss"
    if "include" in low or "lfi" in low or "path" in low:
        return "local_file_inclusion"
    if "shell" in low or "exec" in low:
        return "exec"
    if "unserialize" in low:
        return "unserialize"
    if "option" in low:
        return "arbitrary_options_update"
    if "role" in low or "priv" in low or "auth_cookie" in low:
        return "privilege_escalation"
    return psalm_type or "unknown"


def build_psalm_xml(
    workspace: Path,
    stubs_dir: Path | None = None,
    *,
    php_version: str = "8.2",
    rel_files: list[str] | None = None,
) -> str:
    """Build a ready-to-use Psalm 7 taint-analysis config referencing Cog 3 stubs."""
    ws = escape(str(workspace))
    stubs_block = ""
    if stubs_dir is not None:
        stub_files = sorted(stubs_dir.rglob("*.php"))
        if stub_files:
            lines = "\n".join(f'        <file name="{escape(str(p))}" />' for p in stub_files)
            stubs_block = f"    <stubs>\n{lines}\n    </stubs>\n"

    if rel_files:
        existing = [rf for rf in rel_files if (workspace / rf).is_file()]
        file_entries = "\n".join(
            f'        <file name="{escape(str(workspace / rf))}" />'
            for rf in existing
        )
        project_files_block = f"    <projectFiles>\n{file_entries}\n    </projectFiles>\n"
    else:
        # Psalm hard-fails config parsing when an ignoreFiles directory
        # does not exist, so only emit entries for present directories.
        ignores = [
            d for d in ("vendor", "freemius", "vendor_prefixed",
                        "vendor-prefixed", "action-scheduler",
                        "jetpack_vendor", "node_modules")
            if (workspace / d).is_dir()
        ]
        ignore_block = ""
        if ignores:
            ignore_lines = "\n".join(
                f'            <directory name="{ws}/{escape(d)}" />' for d in ignores
            )
            ignore_block = f"        <ignoreFiles>\n{ignore_lines}\n        </ignoreFiles>\n"
        project_files_block = (
            "    <projectFiles>\n"
            f'        <directory name="{ws}" />\n'
            f"{ignore_block}"
            "    </projectFiles>\n"
        )

    return (
        '<?xml version="1.0"?>\n'
        '<psalm\n'
        f'    phpVersion="{escape(php_version)}"\n'
        '    errorLevel="4"\n'
        '    resolveFromConfigFile="false"\n'
        '    findUnusedCode="false"\n'
        '    runTaintAnalysis="true"\n'
        '    xmlns="https://getpsalm.org/schema/config"\n'
        '>\n'
        f'{project_files_block}'
        f'{stubs_block}'
        '</psalm>\n'
    )


def parse_psalm_json(
    payload: list[dict[str, Any]],
    *,
    eligible_classes: set[str] | None = None,
    workspace: Path | None = None,
) -> list[CandidatePath]:
    """Parse Psalm `--output-format=json` taint entries into CandidatePath objects."""
    candidates: list[CandidatePath] = []
    for item in payload:
        psalm_type = str(item.get("type", ""))
        if psalm_type in _PSALM_NOISE_TYPES:
            continue
        message = str(item.get("message", ""))
        class_id = _map_class_id(psalm_type, message)
        if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
            continue

        raw_file = str(item.get("file_name") or item.get("file_path") or "")
        raw_file = _relativize_to_workspace(raw_file, workspace)
        canon_file = canonicalize_path(raw_file)
        line = int(item.get("line_from") or item.get("line") or 0)
        snippet = str(item.get("snippet") or "")

        trace = item.get("taint_trace") or []
        if isinstance(trace, list) and trace:
            source_node = str(trace[0].get("label", "")) if isinstance(trace[0], dict) else str(trace[0])
            sink_node = str(trace[-1].get("label", "")) if isinstance(trace[-1], dict) else str(trace[-1])
            intermediates = [
                str(t.get("label", "")) if isinstance(t, dict) else str(t)
                for t in trace[1:-1]
            ]
        else:
            source_node = str(item.get("source_node") or "unknown")
            sink_node = str(item.get("sink_node") or message or psalm_type)
            intermediates = []

        cid = _make_candidate_id("psalm", class_id, canon_file, line, sink_node)
        candidates.append(
            CandidatePath(
                id=cid,
                class_id=class_id,
                engine="psalm",
                canonical_file=canon_file,
                line=line,
                source_node=source_node,
                intermediates=intermediates,
                sink_node=sink_node,
                snippet=snippet,
                context=str(item.get("context") or snippet),
                metadata={"psalm_type": psalm_type, "message": message},
            )
        )
    return candidates


def parse_psalm_sarif(
    sarif: dict[str, Any],
    *,
    eligible_classes: set[str] | None = None,
    workspace: Path | None = None,
    report_dir: Path | None = None,
) -> list[CandidatePath]:
    """Parse Psalm SARIF 2.1.0 taint output into CandidatePath objects.

    ``report_dir`` is the directory the SARIF report was written to;
    Psalm URIs are relative to it, so it is required to absolutize
    them before relativizing to the workspace. Noise types are
    filtered exactly like the JSON path (``_PSALM_NOISE_TYPES``).
    """
    candidates: list[CandidatePath] = []
    for run in sarif.get("runs", []) or []:
        for result in run.get("results", []) or []:
            rule_id = str(result.get("ruleId") or "")
            if rule_id in _PSALM_NOISE_TYPES:
                continue
            message = str((result.get("message") or {}).get("text") or "")
            class_id = _map_class_id(rule_id, message)
            if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
                continue

            locs = result.get("locations") or []
            phys = (locs[0].get("physicalLocation") or {}) if locs else {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            uri = _relativize_to_workspace(uri, workspace, base_dir=report_dir)
            canon_file = canonicalize_path(uri)
            region = phys.get("region") or {}
            line = int(region.get("startLine") or 0)
            snippet = str((region.get("snippet") or {}).get("text") or "")

            flows = result.get("codeFlows") or []
            source_node = ""
            sink_node = ""
            intermediates: list[str] = []
            if flows:
                tflows = flows[0].get("threadFlows") or []
                if tflows:
                    steps = tflows[0].get("locations") or []
                    labels = [
                        str(((s.get("location") or {}).get("message") or {}).get("text") or "")
                        for s in steps
                    ]
                    labels = [lbl for lbl in labels if lbl]
                    if labels:
                        source_node = labels[0]
                        sink_node = labels[-1]
                        intermediates = labels[1:-1]

            if not source_node:
                source_node = "unknown"
            if not sink_node:
                sink_node = message or rule_id

            cid = _make_candidate_id("psalm", class_id, canon_file, line, sink_node)
            candidates.append(
                CandidatePath(
                    id=cid,
                    class_id=class_id,
                    engine="psalm",
                    canonical_file=canon_file,
                    line=line,
                    source_node=source_node,
                    intermediates=intermediates,
                    sink_node=sink_node,
                    snippet=snippet,
                    context=snippet,
                    metadata={"rule_id": rule_id, "message": message},
                )
            )
    return candidates


def run_psalm(
    workspace: Path,
    *,
    stubs_dir: Path | None = None,
    eligible_classes: set[str] | None = None,
    timeout_s: int = 120,
    rel_files: list[str] | None = None,
    tool_version: str | None = None,
    raw_sarif_path: Path | None = None,
) -> tuple[list[CandidatePath], list[str]]:
    """Run Psalm 7 taint analysis via subprocess if installed."""
    warnings: list[str] = []
    psalm_bin = shutil.which("psalm") or shutil.which("psalm.phar")
    if not psalm_bin:
        warnings.append("Psalm binary not found on PATH; skipping Psalm subprocess.")
        return ([], warnings)

    resolved_version = tool_version if tool_version is not None else probe_cli_version(_php_command(psalm_bin, [])[0] if False else psalm_bin)
    version_match = re.search(r"\bPsalm\s+v?(\d+)(?:\.|\b)", resolved_version or "", re.IGNORECASE)
    if version_match is None:
        version_match = re.fullmatch(r"\s*v?(\d+)(?:\.\d+){1,2}\s*", resolved_version or "")
    if version_match is None:
        warnings.append("Psalm version is unknown; only verified major version 7 is accepted as a witness.")
        return ([], warnings)
    if int(version_match.group(1)) != PSALM_REQUIRED_MAJOR:
        warnings.append(
            f"Psalm major version {version_match.group(1)} is unsupported; expected Psalm {PSALM_REQUIRED_MAJOR}."
        )
        return ([], warnings)

    try:
        import os

        cmd = [
            psalm_bin,
            "--taint-analysis",
            "--output-format=sarif" if raw_sarif_path is not None else "--output-format=json",
            "--no-progress",
        ]
        cache_dir = os.environ.get("PSALM_CACHE_DIR", "").strip()
        if cache_dir:
            Path(cache_dir).mkdir(parents=True, exist_ok=True)
            cmd.append(f"--cache-directory={cache_dir}")
        threads = os.environ.get("PSALM_THREADS", "").strip()
        if threads.isdigit() and int(threads) > 0:
            cmd.append(f"--threads={int(threads)}")

        with tempfile.TemporaryDirectory(prefix="cog4_psalm_") as tmp_dir:
            cfg_path = Path(tmp_dir) / "psalm.xml"
            cfg_path.write_text(
                build_psalm_xml(workspace, stubs_dir, rel_files=rel_files),
                encoding="utf-8",
            )
            cmd.insert(1, f"--config={cfg_path}")
            cmd = _php_command(psalm_bin, cmd[1:])
            proc = run_with_tree_timeout(
                cmd,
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
                warnings.append("Psalm returned no SARIF bytes; analyzer coverage is incomplete.")
        else:
            stdout = raw_output.decode("utf-8", errors="replace").strip() if isinstance(raw_output, (bytes, bytearray)) else str(raw_output).strip()
        if not stdout:
            err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()[:600] if isinstance(proc.stderr, (bytes, bytearray)) else str(proc.stderr or "").strip()[:600]
            if err:
                warnings.append(f"Psalm produced no output (rc={proc.returncode}): {err}")
            return ([], warnings)
        data = json.loads(stdout)
        if isinstance(data, list):
            return (parse_psalm_json(data, eligible_classes=eligible_classes, workspace=workspace), warnings)
        if isinstance(data, dict) and "runs" in data:
            repo = raw_sarif_path.parent if raw_sarif_path is not None else None
            return (parse_psalm_sarif(data, eligible_classes=eligible_classes, workspace=workspace, report_dir=repo), warnings)
        warnings.append("Unexpected Psalm output structure.")
        return ([], warnings)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        warnings.append(f"Psalm runner failed: {exc}")
        return ([], warnings)
