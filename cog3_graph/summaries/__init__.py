"""Hook-mediated interprocedural summaries (Plan 09, Wave 2 foundation).

Extracts deterministic per-function summaries (sinks, guards, sanitizers, state
writes, return taint), hook registration/firing edges, and simple call edges.
Feature flag: ``hook_mediated_summaries`` (env
``WP_AUDIT_HOOK_MEDIATED_SUMMARIES=1``); default off.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

from policies.constants import SUMMARIES_SINK_PATTERNS as _SINK_PATTERNS
from policies.constants import SUMMARIES_GUARD_PATTERNS as _GUARD_PATTERNS
from policies.constants import SUMMARIES_SANITIZER_RE as _SANITIZER_RE

try:
    from cog3_graph.php_parser_fallback import strip_comments_and_strings
except Exception:  # pragma: no cover - import fallback keeps module standalone
    def strip_comments_and_strings(code: str) -> str:  # type: ignore[no-redef]
        return code

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "hook_mediated_summaries"
FLAG_ENV = "WP_AUDIT_HOOK_MEDIATED_SUMMARIES"

_CLASS_RE = re.compile(r"\b(?:class|trait|interface)\s+([A-Za-z_]\w*)")
_FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")

_INPUT_RE = re.compile(r"\$_(?:GET|POST|REQUEST|FILES|COOKIE)\b|php://input")
_ADD_HOOK_RE = re.compile(
    r"\b(add_action|add_filter)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*(['\"]?[^,'\")]+['\"]?|[^,)]+)"
)
_FIRE_HOOK_RE = re.compile(r"\b(do_action|apply_filters)\s*\(\s*['\"]([^'\"]+)['\"]")
_CALL_RE = re.compile(r"(?:(?<![A-Za-z0-9_>])|->|::)([A-Za-z_]\w*)\s*\(")


def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _brace_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    for idx in range(start_idx, len(lines)):
        depth += lines[idx].count("{") - lines[idx].count("}")
        if depth <= 0 and idx >= start_idx:
            return idx + 1
        if depth > 0 and idx == start_idx:
            continue
    return len(lines)


def _block_ranges(lines: list[str], pattern: re.Pattern[str]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    for i, line in enumerate(lines):
        match = pattern.search(line)
        if not match:
            continue
        if "{" not in line and i + 1 < len(lines) and "{" in lines[i + 1]:
            start = i
        else:
            start = i
        end = _brace_end(lines, start)
        blocks.append(
            {
                "name": match.group(1),
                "start": start + 1,
                "end": end,
                "params": match.group(2) if match.lastindex and match.lastindex >= 2 else "",
            }
        )
    return blocks


def _match_lines(body: str, start_line: int, pattern: re.Pattern[str]) -> list[tuple[str, int, str]]:
    hits = []
    for match in pattern.finditer(body):
        line = start_line + body.count("\n", 0, match.start())
        hits.append((match.group(0), line, match.group(0)))
    return hits


def _summarize_function(
    *,
    rel: str,
    text: str,
    lines: list[str],
    func: dict[str, Any],
    class_name: str | None,
    file_sha: str,
) -> dict[str, Any]:
    start, end = func["start"], func["end"]
    body = "\n".join(lines[start - 1 : end])
    # Regex evidence must not fire on comments/strings: scan masked body
    # (offsets/newlines preserved), keep raw body only for line slicing.
    scan_body = strip_comments_and_strings(body)
    name = func["name"]
    sink_effects = []
    for kind, pattern in _SINK_PATTERNS:
        for match in pattern.finditer(scan_body):
            line = start + scan_body.count("\n", 0, match.start())
            sink_effects.append({"kind": kind, "line": line, "expr": match.group(0)})
    guard_effect = []
    for kind, pattern in _GUARD_PATTERNS:
        for match in pattern.finditer(scan_body):
            line = start + scan_body.count("\n", 0, match.start())
            guard_effect.append(
                {
                    "kind": kind,
                    "line": line,
                    "expr": match.group(0),
                    "capability": match.group(1) if match.groups() else None,
                }
            )
    sanitizer_effect = [
        {"sanitizer": m.group(1), "line": start + scan_body.count("\n", 0, m.start())}
        for m in _SANITIZER_RE.finditer(scan_body)
    ]
    state_writes = [
        {"kind": item["kind"], "line": item["line"], "expr": item["expr"]}
        for item in sink_effects
        if item["kind"] in {"OPTIONS_UPDATE", "FILE_WRITE"} or "update_" in item["expr"] or "set_transient" in item["expr"]
    ]
    return_lines = [
        start + i for i, line in enumerate(lines[start - 1 : end]) if re.search(r"\breturn\b", line)
    ]
    input_lines = [start + scan_body.count("\n", 0, m.start()) for m in _INPUT_RE.finditer(scan_body)]
    return_taint = {
        "tainted": bool(input_lines and return_lines),
        "lines": return_lines,
        "input_lines": input_lines,
    }
    calls = []
    for match in _CALL_RE.finditer(scan_body):
        callee = match.group(1)
        if callee in {"if", "for", "foreach", "while", "function", "array", "isset", "empty", "return"}:
            continue
        calls.append(callee)
    func_id = "fn_" + _sha256("|".join((rel, class_name or "", name, str(start))))[:24]
    summary = {
        "schema_version": SCHEMA_VERSION,
        "function_id": func_id,
        "name": name,
        "class_name": class_name,
        "file": rel,
        "file_sha256": file_sha,
        "start_line": start,
        "end_line": end,
        "params": [p.strip() for p in str(func.get("params", "")).split(",") if p.strip()],
        "sink_effects": sink_effects,
        "guard_effect": guard_effect,
        "sanitizer_effect": sanitizer_effect,
        "state_writes": state_writes,
        "return_taint": return_taint,
        "calls": sorted(set(calls)),
        # Regex extraction over masked text is heuristic, never "complete":
        # dynamic dispatch, eval, variable functions and brace-nesting
        # errors are invisible to it. Only widened_recursion overrides.
        "completeness": "regex_heuristic",
    }
    body_canon = json.dumps({k: v for k, v in summary.items() if k != "receipt"}, sort_keys=True, separators=(",", ":"))
    summary["receipt"] = _sha256(body_canon)
    return summary


def _extract_hook_edges(rel: str, text: str) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for match in _ADD_HOOK_RE.finditer(text):
        hook_kind, hook_name, callback = match.group(1), match.group(2), match.group(3).strip().strip("'\"")
        line = text.count("\n", 0, match.start()) + 1
        edges.append(
            {
                "schema_version": SCHEMA_VERSION,
                "hook_name": hook_name,
                "hook_kind": hook_kind,
                "firing_file": rel,
                "firing_line": line,
                "callback": callback,
                "argument_map": [],
                "priority": None,
                "receipt": _sha256(f"{rel}:{line}:{hook_name}:{callback}"),
            }
        )
    for match in _FIRE_HOOK_RE.finditer(text):
        hook_kind, hook_name = match.group(1), match.group(2)
        line = text.count("\n", 0, match.start()) + 1
        edges.append(
            {
                "schema_version": SCHEMA_VERSION,
                "hook_name": hook_name,
                "hook_kind": hook_kind,
                "firing_file": rel,
                "firing_line": line,
                "callback": None,
                "argument_map": [],
                "priority": None,
                "receipt": _sha256(f"{rel}:{line}:{hook_name}:fire"),
            }
        )
    return edges


def analyze_workspace(workspace: Path | str, php_texts: dict[str, str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    root = Path(workspace).resolve()
    summaries: list[dict[str, Any]] = []
    hook_edges: list[dict[str, Any]] = []
    # Item 7: shared in-memory texts when supplied; else legacy disk reads.
    _items = sorted(php_texts.items()) if php_texts is not None else None
    if _items is None:
        _items = []
        for path in sorted(root.rglob("*.php")):
            rel = path.relative_to(root).as_posix()
            if rel.startswith(("vendor/", "node_modules/", "ac_vendor/")):
                continue
            try:
                _items.append((rel, path.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                continue
    for rel, text in _items:
        if rel.startswith(("vendor/", "node_modules/", "ac_vendor/")):
            continue
        lines = text.splitlines()
        file_sha = _sha256(text)
        class_blocks = _block_ranges(lines, _CLASS_RE)
        func_blocks = _block_ranges(lines, _FUNC_RE)
        for func in func_blocks:
            class_name = None
            for block in class_blocks:
                if block["start"] <= func["start"] <= block["end"]:
                    if class_name is None or (block["end"] - block["start"]) < 10000:
                        class_name = block["name"]
            summaries.append(
                _summarize_function(
                    rel=rel, text=text, lines=lines, func=func, class_name=class_name, file_sha=file_sha
                )
            )
        hook_edges.extend(_extract_hook_edges(rel, text))

    by_name: dict[str, list[dict[str, Any]]] = {}
    for summary in summaries:
        by_name.setdefault(summary["name"], []).append(summary)
    call_edges: list[dict[str, Any]] = []
    recursively_widened: set[str] = set()
    for summary in summaries:
        for callee in list(summary.get("calls") or []):
            candidates = by_name.get(callee, [])
            if summary["name"] == callee:
                recursively_widened.add(summary["function_id"])
            if candidates:
                target = candidates[0]
                resolved = True
                kind = "method" if target.get("class_name") else "function"
            else:
                target = None
                resolved = False
                kind = "unknown"
            call_edges.append(
                {
                    "schema_version": SCHEMA_VERSION,
                    "caller": summary["function_id"],
                    "callee": target["function_id"] if target else callee,
                    "callee_name": callee,
                    "kind": kind,
                    "resolved": resolved,
                    "file": summary["file"],
                    "line": summary["start_line"],
                }
            )
    for summary in summaries:
        if not summary.get("calls"):
            summary["completeness"] = "regex_heuristic_no_calls"
        if summary["function_id"] in recursively_widened:
            summary["completeness"] = "widened_recursion"
        summary["receipt"] = _sha256(
            json.dumps({k: v for k, v in summary.items() if k != "receipt"}, sort_keys=True, separators=(",", ":"))
        )
    summaries.sort(key=lambda s: (s["file"], s["start_line"], s["name"]))
    hook_edges.sort(key=lambda e: (e["hook_name"], e["firing_file"], e["firing_line"], str(e.get("callback"))))
    call_edges.sort(key=lambda e: (e["file"], e["line"], e["callee_name"]))
    return summaries, hook_edges, call_edges


def validate_function_summary(record: dict[str, Any]) -> None:
    required = {
        "schema_version", "function_id", "name", "file", "start_line", "end_line",
        "sink_effects", "guard_effect", "sanitizer_effect", "state_writes",
        "return_taint", "completeness", "receipt",
    }
    missing = sorted(required - set(record))
    if missing:
        raise ValueError(f"function summary missing fields: {', '.join(missing)}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported function summary schema_version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plugin-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    summaries, hook_edges, call_edges = analyze_workspace(args.plugin_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for summary in summaries:
            validate_function_summary(summary)
            handle.write(json.dumps(summary, sort_keys=True) + "\n")
    for suffix, rows in (("hook_edges", hook_edges), ("call_edges", call_edges)):
        side = args.out.with_name(args.out.stem + f"_{suffix}.jsonl")
        side.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + ("\n" if rows else ""), encoding="utf-8")
    print(json.dumps({"summaries": len(summaries), "hook_edges": len(hook_edges), "call_edges": len(call_edges), "out": str(args.out)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
