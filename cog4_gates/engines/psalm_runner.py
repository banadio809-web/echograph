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
from .version_probe import probe_cli_version
from .opengrep_runner import run_with_tree_timeout

PSALM_REQUIRED_MAJOR = 7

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
        file_entries = "\n".join(
            f'        <file name="{escape(str(workspace / rf))}" />'
            for rf in rel_files
        )
        project_files_block = f"    <projectFiles>\n{file_entries}\n    </projectFiles>\n"
    else:
        project_files_block = (
            "    <projectFiles>\n"
            f'        <directory name="{ws}" />\n'
            "        <ignoreFiles>\n"
            f'            <directory name="{ws}/vendor" />\n'
            f'            <directory name="{ws}/freemius" />\n'
            f'            <directory name="{ws}/vendor_prefixed" />\n'
            f'            <directory name="{ws}/vendor-prefixed" />\n'
            f'            <directory name="{ws}/action-scheduler" />\n'
            f'            <directory name="{ws}/jetpack_vendor" />\n'
            f'            <directory name="{ws}/node_modules" />\n'
            "        </ignoreFiles>\n"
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
        message = str(item.get("message", ""))
        class_id = _map_class_id(psalm_type, message)
        if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
            continue

        raw_file = str(item.get("file_name") or item.get("file_path") or "")
        if workspace and raw_file:
            try:
                raw_file = str(Path(raw_file).relative_to(workspace))
            except ValueError:
                pass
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
) -> list[CandidatePath]:
    """Parse Psalm SARIF 2.1.0 taint output into CandidatePath objects."""
    candidates: list[CandidatePath] = []
    for run in sarif.get("runs", []) or []:
        for result in run.get("results", []) or []:
            rule_id = str(result.get("ruleId") or "")
            message = str((result.get("message") or {}).get("text") or "")
            class_id = _map_class_id(rule_id, message)
            if eligible_classes and not (ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id})) & eligible_classes):
                continue

            locs = result.get("locations") or []
            phys = (locs[0].get("physicalLocation") or {}) if locs else {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            if workspace and uri:
                try:
                    uri = str(Path(uri).relative_to(workspace))
                except ValueError:
                    pass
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

    resolved_version = tool_version if tool_version is not None else probe_cli_version(psalm_bin)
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
            stdout = str(raw_output).strip()
        if not stdout:
            return ([], warnings)
        data = json.loads(stdout)
        if isinstance(data, list):
            return (parse_psalm_json(data, eligible_classes=eligible_classes, workspace=workspace), warnings)
        if isinstance(data, dict) and "runs" in data:
            return (parse_psalm_sarif(data, eligible_classes=eligible_classes, workspace=workspace), warnings)
        warnings.append("Unexpected Psalm output structure.")
        return ([], warnings)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        warnings.append(f"Psalm runner failed: {exc}")
        return ([], warnings)
