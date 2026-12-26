"""PHP Code Property Graph (CPG) analyzer implementing Skoruppa et al. (2017) strategies.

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

# ---------------------------------------------------------------------------
# Sources, Sinks, and Sanitizers (Section 3.3)
# ---------------------------------------------------------------------------

SERVER_LOW_SOURCES = frozenset({"_GET", "_POST", "_REQUEST", "_FILES", "_COOKIE"})
CLIENT_LOW_SOURCES = frozenset({"_GET", "_POST", "_REQUEST"})

# WordPress security invariants:
# - is_admin() only checks request context (/wp-admin/), never auth/authz.
# - intval()/absint() clear injection taint, never IDOR resource-selection taint.
NON_AUTH_GATE_FUNCTIONS = frozenset({"is_admin", "is_network_admin", "is_user_admin"})
IDOR_CLASSES = frozenset({"idor", "broken_access_control", "arbitrary_file_deletion"})

_SUPERGLOBAL_RE = re.compile(
    r"\$(_GET|_POST|_REQUEST|_FILES|_COOKIE|_SERVER)(?:\s*\[\s*['\"]([^'\"]+)['\"]\s*\])?"
)

_SINK_PATTERNS: dict[str, re.Pattern[str]] = {
    "sql_injection": re.compile(
        r"(?:\$wpdb\s*->\s*(?:query|get_results|get_var|get_row)|\b(?:mysql_query|pg_query|sqlite_query))\s*\(",
        re.IGNORECASE,
    ),
    "command_injection": re.compile(
        r"\b(?:exec|shell_exec|system|passthru|popen)\s*\(",
        re.IGNORECASE,
    ),
    "code_injection": re.compile(r"\beval\s*\(", re.IGNORECASE),
    "local_file_inclusion": re.compile(
        r"(?<![\$a-zA-Z0-9_>])\b(?:include|include_once|require|require_once)\b",
        re.IGNORECASE,
    ),
    "file_io": re.compile(r"\bfopen\s*\(", re.IGNORECASE),
    "arbitrary_file_read": re.compile(
        r"\b(?:readfile|file_get_contents|fopen)\s*\(", re.IGNORECASE
    ),
    "arbitrary_file_deletion": re.compile(
        r"\b(?:unlink|wp_delete_file)\s*\(", re.IGNORECASE
    ),
    "arbitrary_file_upload": re.compile(
        r"\b(?:move_uploaded_file|wp_handle_upload|wp_upload_bits|media_handle_upload)\s*\(",
        re.IGNORECASE,
    ),
    "rce": re.compile(
        r"\b(?:eval|assert|exec|shell_exec|system|passthru|proc_open|popen)\s*\(",
        re.IGNORECASE,
    ),
    "auth_bypass": re.compile(
        r"\b(?:wp_set_auth_cookie|wp_set_current_user)\s*\(", re.IGNORECASE
    ),
    "priv_esc": re.compile(
        r"\b(?:wp_insert_user|wp_update_user|wp_create_user|add_cap|set_role)\s*\(",
        re.IGNORECASE,
    ),
    "xss": re.compile(r"\b(?:echo|print|printf|vprintf)\b", re.IGNORECASE),
    "session_fixation": re.compile(r"\bsetcookie\s*\(", re.IGNORECASE),
    "unserialize": re.compile(r"\bunserialize\s*\(", re.IGNORECASE),
    "arbitrary_options_update": re.compile(r"\bupdate_(?:site_)?option\s*\(", re.IGNORECASE),
    "ssrf": re.compile(
        r"\b(?:wp_remote_get|wp_remote_post|wp_remote_head|wp_remote_request|file_get_contents|fopen|curl_init)\s*\(",
        re.IGNORECASE,
    ),
    "open_redirect": re.compile(
        r"\b(?:wp_redirect|header)\s*\(",
        re.IGNORECASE,
    ),
    "broken_access_control": re.compile(
        r"\b(?:get_post|get_user_by|get_userdata|get_option|get_user_meta)\s*\(",
        re.IGNORECASE,
    ),
    "privilege_escalation": re.compile(
        r"\b(?:wp_insert_user|wp_update_user|wp_create_user|set_role|add_role)\s*\(",
        re.IGNORECASE,
    ),
    "file_upload": re.compile(
        r"\b(?:move_uploaded_file|wp_handle_upload|wp_upload_bits)\s*\(",
        re.IGNORECASE,
    ),
    "header_injection": re.compile(
        r"\b(?:wp_mail|mail|header)\s*\(",
        re.IGNORECASE,
    ),
    "weak_crypto": re.compile(
        r"\b(?:md5|sha1|uniqid|rand|mt_rand)\s*\(",
        re.IGNORECASE,
    ),
    "csv_injection": re.compile(
        r"\bfputcsv\s*\(",
        re.IGNORECASE,
    ),
}

_SANITIZERS_BY_CLASS = {
    "sql_injection": re.compile(r"\b(esc_sql|prepare|wpdb->prepare|sanitize_sql_orderby|PDO::quote|mysqli_real_escape_string|addslashes|wpdb->esc_like|intval|absint)\b", re.I),
    "xss": re.compile(r"\b(esc_html|esc_html__|esc_html_e|esc_attr|esc_attr__|esc_attr_e|esc_url|esc_url_raw|esc_js|wp_kses|wp_kses_post|wp_kses_allowed_html|sanitize_text_field|sanitize_textarea_field|sanitize_title)\b", re.I),
    "path_traversal": re.compile(r"\b(realpath|basename|sanitize_file_name|wp_normalize_path|pathinfo)\b", re.I),
    "command_injection": re.compile(r"\b(escapeshellarg|escapeshellcmd)\b", re.I),
    "unserialize": re.compile(r"\ballowed_classes\s*=>\s*(false|\[\])\b", re.I),
    "file_upload": re.compile(r"\b(wp_check_filetype|sanitize_file_name|get_allowed_mime_types|wp_handle_upload)\b", re.I),
    "ssrf": re.compile(r"\b(wp_safe_remote_get|wp_safe_remote_post|filter_var.*FILTER_VALIDATE_URL|esc_url_raw)\b", re.I),
    "template_injection": re.compile(r"\b(htmlspecialchars|htmlentities|strip_tags)\b", re.I),
    "auth_bypass": re.compile(r"\b(current_user_can|is_user_logged_in|check_ajax_referer|wp_verify_nonce)\b", re.I),
    "open_redirect": re.compile(r"\b(wp_safe_redirect|wp_validate_redirect)\b", re.I),
    "csv_injection": re.compile(r"\b(fputcsv|str_getcsv)\b", re.I),
}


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


_EXCLUDED_DIRS = frozenset(
    {"vendor", "freemius", "vendor_prefixed", "vendor-prefixed", "action-scheduler", "jetpack_vendor", "node_modules"}
)


def scan_workspace_cpg(
    workspace: Path,
    *,
    rel_files: list[str] | None = None,
    vuln_classes: tuple[str, ...] | None = None,
) -> list[FlowPath]:
    """Run two-phase CPG backward taint traversal over PHP files in a workspace directory."""
    files: dict[str, str] = {}
    if rel_files is not None:
        paths = [(rel, workspace / rel) for rel in rel_files]
    else:
        paths = []
        for p in sorted(workspace.rglob("*.php")):
            rel_parts = p.relative_to(workspace).parts
            if any(part in _EXCLUDED_DIRS for part in rel_parts[:-1]):
                continue
            paths.append((str(p.relative_to(workspace)).replace("\\", "/"), p))
    for rel, full in paths:
        if full.is_file():
            files[rel] = full.read_text(encoding="utf-8", errors="replace")
    return trace_backward_flows(files, vuln_classes=vuln_classes)
