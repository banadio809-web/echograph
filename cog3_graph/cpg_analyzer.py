"""DEPRECATED duplicate (roadmap section 9 item 3) — use the Cog4 `cpg` engine.

The adopted implementation is `cog4_gates/engines/cpg_scanner.py::scan_workspace_cpg`,
wired into `cog4_gates/pipeline.py` behind `use_cpg` with receipted
`engine_statuses["cpg"]` coverage. This module is kept only as a legacy
shim: its `scan_workspace_cpg` delegates to the Cog4 engine, and its
Skoruppa helper API (`trace_backward_flows`, `find_low_sources`,
`resolve_unique_method_name`) remains for its unit tests. New code must
not import this module for scanning.

PHP Code Property Graph (CPG) analyzer implementing Skoruppa et al. (2017) strategies.

References:
    Backes, Rieck, Skoruppa, Stock, Yamaguchi — "Efficient and Flexible Discovery
    of PHP Application Vulnerabilities" (IEEE EuroS&P 2017 / phpjoern).

Implemented strategies:
1. Artificial top-level `<file>` function node (Section 3.1.1) so top-level
   PHP code participates in def-use / PDG analysis identically to named functions.
2. Statement-level USE/DEF & backward reaching-definitions traversal (Section 3.1.3).
3. Two-phase sink-indexed query (Section 3.3.4, Figs. 4-5): index security-critical
   sinks first, then traverse backwards along PDG data-dependence edges stopping
   at class-appropriate sanitizers, low sources, or function parameters.
4. Interprocedural `jump_to_call_site_args` (Section 3.3.4): when a backward trace
   reaches a function parameter `param_idx`, jump to matching call-site arguments
   and recurse with cycle detection.
5. Unique-method-name fallback resolution (Section 3.1.4): resolve `$obj->method()`
   when `method` is defined in exactly one class in the project.
6. Refined `$_SERVER` source modeling (Section 3.3.1): treat only `HTTP_*` and
   `QUERY_STRING` keys as attacker-controlled HTTP request inputs (and treat
   `$_COOKIE` as a source for server-side classes, not client-side XSS).

Strictly defensive static source-code analysis; zero exploit generation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from policies.constants import SERVER_LOW_SOURCES, CLIENT_LOW_SOURCES
from policies.constants import IDOR_CLASSES
from policies.constants import NON_AUTH_GATE_FUNCTIONS as NON_AUTH_GATE_FUNCTIONS
from policies.constants import CPG_ANALYZER_SINK_PATTERNS as _SINK_PATTERNS
from policies.constants import CPG_ANALYZER_SANITIZERS as _SANITIZERS_BY_CLASS

# ---------------------------------------------------------------------------
# Sources, Sinks, and Sanitizers (Section 3.3)
# ---------------------------------------------------------------------------

# WordPress security invariants:
# - is_admin() only checks request context (/wp-admin/), never auth/authz.
# - intval()/absint() clear injection taint, never IDOR resource-selection taint.
# Single policy plane: source/sink/sanitizer patterns live in
# policies/echograph/pattern_policies.json (schema-validated at load).
_SUPERGLOBAL_RE = re.compile(
    r"\$(_GET|_POST|_REQUEST|_FILES|_COOKIE|_SERVER)(?:\s*\[\s*['\"]([^'\"]+)['\"]\s*\])?"
)



_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_RE = re.compile(r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.=|=)(?![=>])\s*(.+?)\s*;?\s*$")
_FUNC_DEF_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)")
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_\\]*)\s*\(([^;]*?)\)")
_SKIP_CALL_NAMES = frozenset(
    {"if", "elseif", "for", "foreach", "while", "switch", "catch", "function", "return", "echo", "print", "isset", "empty", "array"}
)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Statement:
    line: int
    code: str
    defs: frozenset[str]
    uses: frozenset[str]


@dataclass(frozen=True)
class FunctionUnit:
    fqname: str  # "<file>" for artificial top-level node
    file: str
    params: tuple[str, ...]
    statements: tuple[Statement, ...]


@dataclass(frozen=True)
class CallSite:
    caller_fq: str
    callee_name: str
    file: str
    line: int
    args: tuple[str, ...]


@dataclass(frozen=True)
class FlowPath:
    vuln_class: str
    sink_file: str
    sink_line: int
    sink_code: str
    source_kind: str
    steps: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "vuln_class": self.vuln_class,
            "sink_file": self.sink_file,
            "sink_line": self.sink_line,
            "sink_code": self.sink_code,
            "source_kind": self.source_kind,
            "steps": list(self.steps),
            "truncated": self.truncated,
        }


def find_low_sources(code: str, *, client_side: bool = False) -> list[str]:
    """Identify attacker-controlled HTTP request inputs per Section 3.3.1."""
    allowed = CLIENT_LOW_SOURCES if client_side else SERVER_LOW_SOURCES
    found: list[str] = []
    for match in _SUPERGLOBAL_RE.finditer(code):
        sg = match.group(1)
        key = match.group(2)
        if sg in allowed:
            found.append(f"${sg}[{key!r}]" if key else f"${sg}")
        elif sg == "_SERVER" and key:
            if key.startswith("HTTP_") or key == "QUERY_STRING":
                found.append(f"$_SERVER[{key!r}]")
    return found


def _split_args(arg_str: str) -> tuple[str, ...]:
    if not arg_str.strip():
        return ()
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    quote = ""
    for ch in arg_str:
        if quote:
            buf.append(ch)
            if ch == quote and (len(buf) < 2 or buf[-2] != "\\"):
                quote = ""
        elif ch in "'\"":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return tuple(parts)


def _extract_stmt_use_def(code: str) -> tuple[frozenset[str], frozenset[str]]:
    m = _ASSIGN_RE.match(code)
    if m:
        lhs = m.group(1)
        rhs = m.group(2)
        uses = {v for v in _VAR_RE.findall(rhs) if v not in ("this",)}
        return frozenset({lhs}), frozenset(uses)
    uses = {v for v in _VAR_RE.findall(code) if v not in ("this",)}
    return frozenset(), frozenset(uses)


def _parse_params(raw_params: str) -> tuple[str, ...]:
    names: list[str] = []
    for part in _split_args(raw_params):
        m = _VAR_RE.search(part)
        if m:
            names.append(m.group(1))
    return tuple(names)


def parse_file_units(file_label: str, code: str) -> tuple[list[FunctionUnit], list[CallSite]]:
    """Extract function units plus an artificial `<file>` top-level node (Section 3.1.1)."""
    units: list[FunctionUnit] = []
    calls: list[CallSite] = []

    lines = code.splitlines()
    current_fn: str | None = None
    current_params: tuple[str, ...] = ()
    brace_depth = 0
    fn_start_depth = 0
    fn_stmts: list[Statement] = []
    top_stmts: list[Statement] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue

        if current_fn is None:
            fm = _FUNC_DEF_RE.search(stripped)
            if fm:
                current_fn = fm.group(1)
                current_params = _parse_params(fm.group(2))
                fn_start_depth = brace_depth
                fn_stmts = []
                brace_depth += stripped.count("{") - stripped.count("}")
                if brace_depth <= fn_start_depth and "}" in stripped:
                    units.append(FunctionUnit(current_fn, file_label, current_params, tuple(fn_stmts)))
                    current_fn = None
                continue

        defs, uses = _extract_stmt_use_def(stripped)
        stmt = Statement(line=idx, code=stripped, defs=defs, uses=uses)
        target_caller = current_fn or "<file>"
        if current_fn is not None:
            fn_stmts.append(stmt)
        else:
            top_stmts.append(stmt)

        for cm in _CALL_RE.finditer(stripped):
            callee = cm.group(1)
            if callee.lower() in _SKIP_CALL_NAMES:
                continue
            calls.append(
                CallSite(
                    caller_fq=target_caller,
                    callee_name=callee.split("\\")[-1],
                    file=file_label,
                    line=idx,
                    args=_split_args(cm.group(2)),
                )
            )

        brace_depth += stripped.count("{") - stripped.count("}")
        if current_fn is not None and brace_depth <= fn_start_depth and "}" in stripped:
            units.append(FunctionUnit(current_fn, file_label, current_params, tuple(fn_stmts)))
            current_fn = None
            fn_stmts = []

    if current_fn is not None:
        units.append(FunctionUnit(current_fn, file_label, current_params, tuple(fn_stmts)))
    if top_stmts:
        units.append(FunctionUnit("<file>", file_label, (), tuple(top_stmts)))
    return units, calls


def _stmt_sanitizes_var(code: str, vuln_class: str) -> bool:
    # intval()/absint() never clear IDOR/resource-selection authorization taint.
    if vuln_class in IDOR_CLASSES:
        return False
    pat = _SANITIZERS_BY_CLASS.get(vuln_class)
    return bool(pat and pat.search(code))


def index_sinks(units: list[FunctionUnit], vuln_class: str) -> list[tuple[FunctionUnit, int]]:
    """Phase 1 (Section 3.3.4): index all statements matching a sink pattern."""
    pat = _SINK_PATTERNS.get(vuln_class)
    if pat is None:
        return []
    hits: list[tuple[FunctionUnit, int]] = []
    client_side = vuln_class in ("xss", "session_fixation")
    for unit in units:
        for i, stmt in enumerate(unit.statements):
            if not pat.search(stmt.code):
                continue
            # Section 5.2.2 optimization: skip literal-only echo/print/printf statements
            # that reference no variables and contain no attacker-controlled superglobal.
            if vuln_class == "xss" and not stmt.uses and not find_low_sources(stmt.code, client_side=client_side):
                continue
            hits.append((unit, i))
    return hits


def trace_backward_flows(
    files: dict[str, str],
    *,
    vuln_classes: tuple[str, ...] | None = None,
    max_depth: int = 4,
) -> list[FlowPath]:
    """Two-phase sink-indexed backward PDG traversal with interprocedural param jumps."""
    all_units: list[FunctionUnit] = []
    all_calls: list[CallSite] = []
    for label, src in sorted(files.items()):
        u, c = parse_file_units(label, src)
        all_units.extend(u)
        all_calls.extend(c)

    unit_by_name: dict[str, FunctionUnit] = {}
    for u in all_units:
        unit_by_name.setdefault(u.fqname, u)

    callers_of: dict[str, list[CallSite]] = {}
    for cs in all_calls:
        callers_of.setdefault(cs.callee_name, []).append(cs)

    classes = vuln_classes or tuple(_SINK_PATTERNS.keys())
    flows: list[FlowPath] = []

    def _trace_var_in_unit(
        unit: FunctionUnit,
        start_idx: int,
        target_vars: set[str],
        vuln_class: str,
        depth: int,
        max_depth: int,
        visited: set[tuple[str, int, str]],
        trail: list[dict[str, Any]],
    ) -> tuple[list[tuple[str, list[dict[str, Any]]]], bool]:
        """Trace backward through a unit; returns (findings, truncated).

        ``truncated`` is True when the interprocedural depth cap stopped
        further traversal before reaching a source — callers must not treat
        a bounded stop as verified-clean code.
        """
        client_side = vuln_class in ("xss", "session_fixation")
        found: list[tuple[str, list[dict[str, Any]]]] = []
        active_vars = set(target_vars)
        truncated = False

        for idx in range(start_idx, -1, -1):
            stmt = unit.statements[idx]
            if idx == start_idx:
                if _stmt_sanitizes_var(stmt.code, vuln_class):
                    # Direct sanitizer wrapping inside the sink call.
                    return found, False
                direct_src = find_low_sources(stmt.code, client_side=client_side)
                if direct_src:
                    found.append((direct_src[0], list(trail)))
                continue

            hit_defs = active_vars & stmt.defs
            if not hit_defs:
                continue

            step = {"file": unit.file, "function": unit.fqname, "line": stmt.line, "code": stmt.code}
            new_trail = trail + [step]

            if _stmt_sanitizes_var(stmt.code, vuln_class):
                # Sanitizer interrupts data dependence for these defined vars.
                active_vars -= hit_defs
                if not active_vars:
                    return found, False
                continue

            src_hits = find_low_sources(stmt.code, client_side=client_side)
            if src_hits:
                found.append((src_hits[0], new_trail))
                active_vars -= hit_defs
                if not active_vars:
                    return found, False
                continue

            # Propagate backwards to RHS USEs.
            active_vars = (active_vars - hit_defs) | (stmt.uses - {"_GET", "_POST", "_REQUEST", "_FILES", "_COOKIE", "_SERVER"})

        # Check remaining active vars against function parameters (interprocedural jump).
        if depth < max_depth and unit.params:
            for var in sorted(active_vars):
                if var not in unit.params:
                    continue
                param_idx = unit.params.index(var)
                for cs in callers_of.get(unit.fqname, []):
                    if param_idx >= len(cs.args):
                        continue
                    key = (cs.caller_fq, cs.line, var)
                    if key in visited:
                        continue
                    caller_unit = unit_by_name.get(cs.caller_fq)
                    if caller_unit is None:
                        continue
                    visited.add(key)
                    arg_expr = cs.args[param_idx]
                    cs_step = {
                        "file": cs.file,
                        "function": cs.caller_fq,
                        "line": cs.line,
                        "code": f"{cs.callee_name}(arg[{param_idx}]={arg_expr})",
                    }
                    client_side_call = vuln_class in ("xss", "session_fixation")
                    arg_src = find_low_sources(arg_expr, client_side=client_side_call)
                    if arg_src:
                        found.append((arg_src[0], trail + [cs_step]))
                        continue
                    arg_vars = {v for v in _VAR_RE.findall(arg_expr) if v != "this"}
                    if not arg_vars:
                        continue
                    cs_idx = next(
                        (i for i, s in enumerate(caller_unit.statements) if s.line == cs.line),
                        len(caller_unit.statements) - 1,
                    )
                    sub_found, sub_truncated = _trace_var_in_unit(
                        caller_unit,
                        cs_idx,
                        arg_vars,
                        vuln_class,
                        depth + 1,
                        max_depth,
                        visited,
                        trail + [cs_step],
                    )
                    found.extend(sub_found)
                    truncated = truncated or sub_truncated
        elif depth >= max_depth:
            # Depth cap hit: bounded traversal stop, not verified-clean.
            truncated = True

        return found, truncated

    for vc in classes:
        for unit, sink_idx in index_sinks(all_units, vc):
            sink_stmt = unit.statements[sink_idx]
            sink_step = {
                "file": unit.file,
                "function": unit.fqname,
                "line": sink_stmt.line,
                "code": sink_stmt.code,
            }
            seed_vars = set(sink_stmt.uses)
            results, truncated = _trace_var_in_unit(
                unit, sink_idx, seed_vars, vc, 0, max_depth, set(), [sink_step]
            )
            for src_kind, steps in results:
                flows.append(
                    FlowPath(
                        vuln_class=vc,
                        sink_file=unit.file,
                        sink_line=sink_stmt.line,
                        sink_code=sink_stmt.code,
                        source_kind=src_kind,
                        steps=tuple(steps),
                        truncated=truncated,
                    )
                )
    return flows


def resolve_unique_method_name(method_name: str, method_index: dict[str, list[int]]) -> int | None:
    """Section 3.1.4 heuristic: resolve `$obj->method()` only if `method` is unique project-wide."""
    candidates = method_index.get(method_name)
    if candidates and len(candidates) == 1:
        return candidates[0]
    return None


def scan_workspace_cpg(
    workspace: Path,
    *,
    rel_files: list[str] | None = None,
    vuln_classes: tuple[str, ...] | None = None,
    php_texts: dict[str, str] | None = None,
) -> list[FlowPath]:
    """DEPRECATED duplicate entry point (item 3 dedupe).

    Delegates to the adopted Cog4 engine so there is one CPG implementation
    on the scanning path; kept only so legacy imports keep working. New code
    must use cog4_gates.engines.cpg_scanner.scan_workspace_cpg.
    """
    from cog4_gates.engines.cpg_scanner import scan_workspace_cpg as _cog4_scan

    _cands = _cog4_scan(
        workspace,
        eligible_classes=set(vuln_classes) if vuln_classes else None,
        rel_files=rel_files,
        php_texts=php_texts,
    )
    return [
        FlowPath(
            vuln_class=c.class_id,
            sink_file=c.canonical_file,
            sink_line=c.line,
            sink_code=c.sink_node or "",
            source_kind=c.source_node or "",
            steps=[{"function": s} for s in (c.intermediates or [])] or [{"function": c.source_node or ""}],
        )
        for c in _cands
    ]
