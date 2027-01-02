"""Code Property Graph (CPG) style taint scanner for Cog 4.

Implements the methodology of Skoruppa et al. (2017),
"Efficient and Flexible Discovery of PHP Application Vulnerabilities":

* AST-like statement graphs per PHP file (syntax)
* Intraprocedural data dependence (reaching definitions, PDG-like) and
  statement-order control flow per function (CFG-like)
* A call graph connecting call sites to function definitions
* Backward taint traversals (the paper's init()/visit()/jumpToCallSiteArgs())
  from security-critical sinks to attacker-controllable sources
* Vulnerability classes from Section 3.3: SQL injection, command injection,
  code injection (eval/include/require), arbitrary file read/write (fopen),
  XSS (echo/print), session fixation (setcookie)
* Attacker-controllable sources from Section 3.3.1: $_GET, $_POST, $_REQUEST,
  $_COOKIE, $_SERVER (HTTP_ headers / QUERY_STRING), $_FILES
* Per-class sanitizers from Section 3.3

Zero external dependencies; standard library only.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..gates import canonicalize_path
from ..models import CandidatePath
from .builtin_scanner import ELIGIBILITY_ALIASES
from policies.constants import CPG_SCANNER_SANITIZER_RE as SANITIZER_RE
from policies.constants import CPG_SCANNER_SANITIZER_BY_CLASS as _SANITIZER_BY_CLASS
from policies.constants import CPG_SCANNER_SINKS as _SINKS
from policies.constants import CPG_SCANNER_SINK_PREFILTER_RE as _SINK_PREFILTER_RE

_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_ASSIGN_RE = re.compile(
    r"^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*;?\s*$", re.DOTALL
)
_FUNC_DEF_RE = re.compile(
    r"\bfunction\s+(?:&\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([^)]*)\)"
)
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_METHOD_CALL_RE = re.compile(
    r"\$[A-Za-z_][A-Za-z0-9_]*\s*->\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("
)

# Attacker-controllable sources (paper Section 3.3.1).
SOURCE_RE = re.compile(
    r"\$_GET\s*\[|\$_POST\s*\[|\$_REQUEST\s*\[|\$_COOKIE\s*\[|"
    r"\$_FILES\s*\[|\$_SERVER\s*\[[^]]*HTTP_|"
    r"\$_SERVER\s*\[[^]]*QUERY_STRING|php://input",
    re.IGNORECASE,
)

# WordPress security invariants mirrored from cog3_graph/cpg_analyzer.py:
# - is_admin() is NEVER an auth gate (true even on unauth admin-ajax.php).
# - intval()/absint() clear injection taint, NOT IDOR resource-selection taint.
NON_AUTH_GATE_FUNCTIONS = frozenset({"is_admin", "is_network_admin", "is_user_admin"})
IDOR_CLASSES = frozenset({"idor", "broken_access_control", "arbitrary_file_deletion"})

# Per-class sanitizers (paper Section 3.3) PLUS the WordPress escaping/
# sanitizing surface. The pre-WP list made every esc_html()/esc_attr() call
# look unsanitized -> false positives on correctly-escaped WP code.
# Mirrors cog3_graph/cpg_analyzer._SANITIZERS_BY_CLASS (keep in sync).
# Single policy plane: patterns live in policies/echograph/pattern_policies.json.
# Sanitizers clear taint only for their own sink class: sanitize_text_field
# does NOT make SQL safe; esc_html does NOT make a JS/attr context safe.

def _stmt_sanitizes(code: str, sink_class: str | None) -> bool:
    pat = _SANITIZER_BY_CLASS.get(sink_class or "", SANITIZER_RE)
    return bool(pat.search(code))

# Security-critical sinks per vulnerability class (paper Sections 3.3.2 / 3.3.3).

# Fast prefilter: a strict superset of every _SINKS pattern, shaped like real
# call sites. Statements that do not match cannot be sinks, so the per-class
# regex loops only run on genuine candidates. This is much tighter than plain
# keyword substrings (which match "display", "requirement", HTML prose, ...)
# and avoids the backtracking cost of searching every sink regex separately.
_CALL_PAREN_SCAN_RE = re.compile(r"[()']|\"")

MAX_DEPTH = 10


@dataclass
class _StmtInfo:
    line: int
    code: str
    defs: list[str]
    uses: list[str]
    calls: list[str]
    sink_class: Optional[str]


@dataclass
class _TaintResult:
    kind: str  # 'source' | 'param' | 'sanitized' | 'dead'
    source_ref: Optional[str] = None
    var: Optional[str] = None
    position: Optional[int] = None
    intermediates: list[str] = field(default_factory=list)


def _vars_in(code: str) -> list[str]:
    return [m.group(1) for m in _VAR_RE.finditer(code)]


def _analyze_stmt(code: str, line: int) -> _StmtInfo:
    defs = [m.group(1) for m in _ASSIGN_RE.finditer(code)]
    all_vars = _vars_in(code)
    uses = [v for v in all_vars if v not in defs]
    calls = [m.group(1) for m in _CALL_RE.finditer(code)]
    calls += [m.group(1) for m in _METHOD_CALL_RE.finditer(code)]
    sink_class: Optional[str] = None
    if _SINK_PREFILTER_RE.search(code):
        for cls, pats in _SINKS.items():
            if any(p.search(code) for p in pats):
                sink_class = cls
                break
    return _StmtInfo(line, code, defs, uses, calls, sink_class)


_PHP_OPEN_TAG_RE = re.compile(r"^\s*<\?(?:php|=)?\b\s*")
_CPG_DELIM_RE = re.compile(r"['\"()\[\]{}]")


def _split_statements(lines: list[str]) -> list[tuple[int, str, list[tuple[int, str]]]]:
    """Split physical lines into logical statements ending with ';' or '}'.

    Each statement also carries a line map ``(line_number, text)`` for the
    physical lines that were joined into it, so callers can recover the exact
    source line of a sink inside multi-line function bodies.
    """
    statements: list[tuple[int, str, list[tuple[int, str]]]] = []
    buf: list[str] = []
    line_map: list[tuple[int, str]] = []
    start = None
    depth = 0
    sq = dq = False
    # Defensive cap: an apostrophe in a comment/heredoc can leave quote
    # state open forever, swallowing the rest of the file into one
    # statement (and quadratic downstream work). Force-flush oversized
    # buffers so scanning stays linear.
    _MAX_STMT_LINES = 400
    # Track the last non-whitespace character of the buffered statement so the
    # terminator check never has to re-join the (possibly huge) buffer on
    # every physical line. Joining a growing buffer per line was quadratic in
    # multi-line statements and dominated scan time on large plugins.
    last_char = ""
    for i, raw in enumerate(lines):
        line = _PHP_OPEN_TAG_RE.sub("", raw.rstrip("\n"))
        stripped = line.strip()
        if not stripped and not buf:
            continue
        if start is None:
            start = i + 1
        buf.append(line)
        if stripped:
            last_char = stripped[-1]
        line_map.append((i + 1, line))
        for match in _CPG_DELIM_RE.finditer(line):
            ch = match.group(0)
            if sq:
                if ch == "'":
                    sq = False
            elif dq:
                if ch == '"':
                    dq = False
            else:
                if ch == "'":
                    sq = True
                elif ch == '"':
                    dq = True
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth = max(0, depth - 1)
        if depth == 0 and not sq and not dq and last_char in (";", "}") or len(buf) >= _MAX_STMT_LINES:
            joined = " ".join(buf).strip()
            if joined:
                statements.append((start, joined, line_map))
            buf = []
            line_map = []
            start = None
            last_char = ""
            sq = dq = False
            depth = 0
    if buf:
        joined = " ".join(buf).strip()
        if joined:
            statements.append((start, joined, line_map))
    return statements


def _locate_substatement_line(
    part: str, line_map: list[tuple[int, str]], fallback: int,
    *, _haystack: str | None = None, _offsets: list[tuple[int, int]] | None = None,
) -> int:
    """Return the physical line where a function-body sub-statement starts.

    ``_haystack``/``_offsets`` optionally supply a prebuilt line-map
    (built once per statement by the caller); when absent they are built
    here from ``line_map`` (legacy behavior).
    """
    normalized = " ".join(part.split())
    if not normalized:
        return fallback
    if _haystack is not None and _offsets is not None:
        joined_parts = _offsets
        haystack = _haystack
    else:
        joined_parts = []
        chunks: list[str] = []
        offset = 0
        for lineno, text in line_map:
            chunk = " ".join(text.split())
            if not chunk:
                continue
            if chunks and offset > 0:
                offset += 1
            joined_parts.append((offset, lineno))
            chunks.append(chunk)
            offset += len(chunk)
        haystack = " ".join(chunks)
    idx = haystack.find(normalized)
    if idx < 0:
        idx = haystack.find(normalized[:48])
    if idx < 0:
        return fallback
    chosen = fallback
    for start_offset, lineno in joined_parts:
        if start_offset <= idx:
            chosen = lineno
        else:
            break
    return chosen


def _build_functions(
    statements: list[tuple[int, str, list[tuple[int, str]]]]
) -> list[dict]:
    """Group statements into functions; top-level code -> __top_level__.

    Mirrors the paper: an artificial top-level function holds each file's
    top-level code so CFG/PDG generation works for scripting-language code.
    """
    functions: list[dict] = []
    top_stmts: list[tuple[int, str, str, _StmtInfo]] = []
    current: Optional[dict] = None
    for idx, (line, code, line_map) in enumerate(statements):
        m = _FUNC_DEF_RE.search(code)
        if m:
            if current is not None:
                functions.append(current)
            current = {
                "name": m.group(1),
                "start_line": line,
                "params": m.group(2),
                "stmts": [],
            }
            # Extract body (single-line functions and multi-line functions).
            brace_pos = code.find("{", m.end())
            if brace_pos != -1:
                close_pos = code.rfind("}")
                body = (code[brace_pos + 1 : close_pos] if close_pos > brace_pos else code[brace_pos + 1 :]).strip()
                if body:
                    # Build the line-map haystack once for this statement;
                    # _locate_substatement_line with a single-line line_map
                    # resolves offsets against it. Rebuilding per sub-part
                    # was quadratic on large multi-line functions.
                    _lm_chunks: list[str] = []
                    _lm_offsets: list[tuple[int, int]] = []
                    _lm_off = 0
                    for _ln, _tx in line_map:
                        _ck = " ".join(_tx.split())
                        if not _ck:
                            continue
                        if _lm_chunks and _lm_off > 0:
                            _lm_off += 1
                        _lm_offsets.append((_lm_off, _ln))
                        _lm_chunks.append(_ck)
                        _lm_off += len(_ck)
                    _lm_haystack = " ".join(_lm_chunks)
                    for sub_i, part in enumerate(p.strip() for p in body.split(";") if p.strip()):
                        stmt_code = part + ";"
                        stmt_line = _locate_substatement_line(part, line_map, line, _haystack=_lm_haystack, _offsets=_lm_offsets)
                        current["stmts"].append(
                            (idx * 100 + sub_i, stmt_line, stmt_code,
                             _analyze_stmt(stmt_code, stmt_line))
                        )
                if close_pos > brace_pos:
                    functions.append(current)
                    current = None
            continue
        info = _analyze_stmt(code, line)
        entry = (idx, line, code, info)
        if current is not None:
            current["stmts"].append(entry)
        else:
            top_stmts.append(entry)
    if current is not None:
        functions.append(current)
    if top_stmts:
        functions.insert(
            0,
            {
                "name": "__top_level__",
                "start_line": top_stmts[0][1],
                "params": "",
                "stmts": top_stmts,
            },
        )
    return functions


def _param_position(params_str: str, var: str) -> Optional[int]:
    params = [p.strip() for p in params_str.split(",") if p.strip()]
    for i, p in enumerate(params):
        m = re.match(r"(?:&\s*)?\$([A-Za-z_]\w*)", p)
        if m and m.group(1) == var:
            return i
    return None


def _call_args(code: str) -> list[str]:
    """Raw argument text inside the outermost call parentheses of `code`."""
    m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
    if not m:
        return []
    start = m.end()
    depth = 1
    i = start
    length = len(code)
    while i < length:
        token = _CALL_PAREN_SCAN_RE.search(code, i)
        if token is None:
            return []
        ch = token.group(0)
        i = token.end()
        if ch == "'" or ch == '"':
            # Skip the quoted string in C-speed find (no escape handling,
            # matching the previous character scanner).
            close = code.find(ch, i)
            if close == -1:
                return []
            i = close + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = code[start:token.start()]
                return [a.strip() for a in inner.split(",") if a.strip()]
    return []


def _build_call_map(functions: list[dict]) -> dict[str, list[tuple]]:
    """callee_name -> [(caller_func_idx, call_stmt_idx, [arg_exprs])]."""
    call_map: dict[str, list[tuple]] = {}
    for f_idx, func in enumerate(functions):
        for (s_idx, line, code, info) in func["stmts"]:
            for call_name in info.calls:
                call_map.setdefault(call_name, []).append(
                    (f_idx, s_idx, _call_args(code))
                )
    return call_map


def _reaching_def(functions: list[dict], f_idx: int, stmt_idx: int, var: str):
    """Most recent assignment to `var` before `stmt_idx` within the function."""
    stmts = functions[f_idx]["stmts"]
    pos = None
    for i, (si, _, _, _) in enumerate(stmts):
        if si == stmt_idx:
            pos = i
            break
    if pos is None:
        return None
    for j in range(pos - 1, -1, -1):
        _, _, dcode, dinfo = stmts[j]
        if var in dinfo.defs:
            return (j, dcode, dinfo)
    return None


def _jump_to_callers(
    functions: list[dict],
    call_map: dict[str, list[tuple]],
    func_name: str,
    position: Optional[int],
    visited: set,
    depth: int,
) -> list[_TaintResult]:
    """Interprocedural jump: paper's jumpToCallSiteArgs()."""
    results: list[_TaintResult] = []
    if position is None:
        return results
    for (c_f_idx, c_stmt_idx, args) in call_map.get(func_name, []):
        if position >= len(args):
            continue
        arg_expr = args[position]
        # Direct attacker source passed as an argument.
        m = SOURCE_RE.search(arg_expr)
        if m:
            results.append(_TaintResult("source", m.group(0), None, None, []))
            continue
        arg_vars = [v for v in _vars_in(arg_expr)]
        if arg_vars:
            results.append(
                _taint(
                    functions,
                    call_map,
                    c_f_idx,
                    c_stmt_idx,
                    arg_vars[0],
                    visited,
                    depth + 1,
                )
            )
    return results


def _taint(
    functions: list[dict],
    call_map: dict[str, list[tuple]],
    f_idx: int,
    stmt_idx: int,
    var: str,
    visited: set,
    depth: int,
) -> _TaintResult:
    """Backward taint traversal: paper's init()/visit().

    Travels backwards along data-dependence edges from a sink argument to a
    low (attacker-controllable) source, sanitizer termination, or a function
    parameter (which triggers an interprocedural jump to callers).
    """
    if depth > MAX_DEPTH:
        return _TaintResult("dead", None, None, None, [])
    key = (f_idx, stmt_idx, var)
    if key in visited:
        return _TaintResult("dead", None, None, None, [])
    visited = visited | {key}

    stmts = functions[f_idx]["stmts"]
    pos = None
    for i, (si, _, _, _) in enumerate(stmts):
        if si == stmt_idx:
            pos = i
            break
    if pos is None:
        return _TaintResult("dead", None, None, None, [])
    stmt_code = stmts[pos][2]

    # Most recent assignment to `var` before this statement (reaching def).
    defn = None
    for j in range(pos - 1, -1, -1):
        _, _, dcode, dinfo = stmts[j]
        if var in dinfo.defs:
            defn = (j, dcode, dinfo)
            break
    if defn is None:
        # No definition in this function: parameter, global, or a direct
        # attacker source referenced in this statement.
        func = functions[f_idx]
        p = _param_position(func["params"], var)
        if p is not None:
            return _TaintResult("param", None, var, p, [])
        m = SOURCE_RE.search(stmt_code)
        if m:
            inter = [var]
            km = re.search(
                r"\$(?:_GET|_POST|_REQUEST|_COOKIE|_FILES|_SERVER)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]",
                stmt_code,
            )
            if km and km.group(1) not in inter:
                inter.append(km.group(1))
            return _TaintResult("source", m.group(0), None, None, inter)
        if SOURCE_RE.search(var):
            return _TaintResult("source", "$" + var, None, None, [var])
        return _TaintResult("dead", None, None, None, [])

    j, dcode, dinfo = defn

    if _stmt_sanitizes(dcode, functions[f_idx].get("_sink_class")):
        return _TaintResult("sanitized", None, None, None, [var])

    if SOURCE_RE.search(dcode):
        m = SOURCE_RE.search(dcode)
        return _TaintResult("source", m.group(0), None, None, [var])

    rhs_vars = [v for v in _vars_in(dcode) if v != var]
    for u in rhs_vars:
        r = _taint(functions, call_map, f_idx, j, u, visited, depth + 1)
        if r.kind == "source":
            return _TaintResult(
                "source", r.source_ref, None, None, [var] + r.intermediates
            )
        if r.kind == "param":
            func_name = functions[f_idx]["name"]
            for cr in _jump_to_callers(
                functions, call_map, func_name, r.position, visited, depth + 1
            ):
                if cr.kind == "source":
                    return _TaintResult(
                        "source", cr.source_ref, None, None, [var] + cr.intermediates
                    )
    return _TaintResult("dead", None, None, None, [])


def _extract_context(lines: list[str], idx: int, window: int = 12) -> str:
    start = max(0, idx - window)
    end = min(len(lines), idx + 3)
    return "\n".join(lines[start:end])


def _make_candidate_id(
    class_id: str, file_path: str, line: int, snippet: str
) -> str:
    raw = f"cpg|{class_id}|{file_path}|{line}|{snippet}"
    return f"cand_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"


def scan_workspace_cpg(
    workspace: Path,
    *,
    eligible_classes: Optional[set[str]] = None,
    rel_files: Optional[list[str]] = None,
    php_texts: Optional[dict[str, str]] = None,
) -> list[CandidatePath]:
    """CPG-style taint scan of PHP files in `workspace`.

    Returns CandidatePath items (engine="cpg") for every source-to-sink
    taint flow that passes the eligibility filter.
    """
    if not workspace.exists():
        return []

    if rel_files is not None:
        targets = [workspace / rf for rf in rel_files if (workspace / rf).is_file()]
    else:
        targets = sorted(workspace.rglob("*.php"))

    candidates: list[CandidatePath] = []
    for php_file in targets:
        content = None
        _raw_rel = str(php_file.relative_to(workspace)).replace("\\", "/")
        if php_texts is not None and _raw_rel in php_texts:
            content = php_texts[_raw_rel]
            rel = canonicalize_path(_raw_rel)
        elif php_texts is not None and canonicalize_path(_raw_rel) in php_texts:
            rel = canonicalize_path(_raw_rel)
            content = php_texts[rel]
        else:
            for _attempt in range(3):
                try:
                    rel = canonicalize_path(str(php_file.relative_to(workspace)))
                    content = php_file.read_text(encoding="utf-8", errors="ignore")
                    break
                except OSError:
                    time.sleep(0.05)
        if content is None:
            continue

        lines = content.splitlines()
        statements = _split_statements(lines)
        functions = _build_functions(statements)
        call_map = _build_call_map(functions)

        for f_idx, func in enumerate(functions):
            for (s_idx, line, code, info) in func["stmts"]:
                if info.sink_class is None:
                    continue
                func["_sink_class"] = info.sink_class
                if eligible_classes and not (
                    ELIGIBILITY_ALIASES.get(
                        info.sink_class, frozenset({info.sink_class})
                    )
                    & eligible_classes
                ):
                    continue

                for var in info.uses:
                    result = _taint(functions, call_map, f_idx, s_idx, var, set(), 0)
                    if result.kind == "param":
                        for cr in _jump_to_callers(
                            functions, call_map, func["name"], result.position, set(), 1
                        ):
                            if cr.kind == "source":
                                result = _TaintResult(
                                    "source", cr.source_ref, None, None, [var] + cr.intermediates
                                )
                                break
                    if result.kind != "source":
                        continue
                    snippet = code
                    context = _extract_context(lines, line - 1)
                    candidates.append(
                        CandidatePath(
                            id=_make_candidate_id(
                                info.sink_class, rel, line, snippet
                            ),
                            class_id=info.sink_class,
                            engine="cpg",
                            canonical_file=rel,
                            line=line,
                            source_node=result.source_ref or "",
                            intermediates=result.intermediates,
                            sink_node=snippet,
                            snippet=snippet,
                            context=context,
                        )
                    )
                    break
    return candidates
