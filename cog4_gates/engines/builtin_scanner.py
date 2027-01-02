"""Dependency-free candidate discovery for common PHP and WordPress sinks."""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_right
from pathlib import Path

from ..gates import REQUEST_INPUT_RE, canonicalize_path
from ..models import CandidatePath

# Single-sourced in policies.class_registry (item 4); re-exported here
# so existing importers (cpg/psalm/opengrep/echograph runners) keep working.
from policies.class_registry import ELIGIBILITY_ALIASES  # noqa: E402,F401

_SINK_PATTERNS: dict[str, re.Pattern[str]] = {
    "sql_injection": re.compile(
        r"(?:\$\w+\s*->\s*(?:query|get_results|get_row|get_var|get_col)|"
        r"\b(?:mysql_query|pg_query|sqlite_query))\s*\(", re.IGNORECASE
    ),
    "xss": re.compile(r"\b(?:echo|print|printf|vprintf)\b", re.IGNORECASE),
    "local_file_inclusion": re.compile(
        r"\b(?:include|include_once|require|require_once)\b", re.IGNORECASE
    ),
    "arbitrary_options_update": re.compile(
        r"\b(?:update_option|update_site_option)\s*\(", re.IGNORECASE
    ),
}
_RENDER_FN_RE = re.compile(r"\b(?:echo|print|printf|vprintf)\b", re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(?:&\s*)?([A-Za-z_]\w*)\s*\(")
_VAR_RE = re.compile(r"\$([A-Za-z_]\w*)")
_XSS_STATEMENT_RES = (_RENDER_FN_RE,)

_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_SQL_RE = _SINK_PATTERNS["sql_injection"]
_XSS_RE = _SINK_PATTERNS["xss"]
_INCLUDE_RE = _SINK_PATTERNS["local_file_inclusion"]
_OPTION_RE = _SINK_PATTERNS["arbitrary_options_update"]
_STORED_SOURCE_RE = re.compile(
    r"\b(?:get_(?:option|site_option|post_meta|user_meta|term_meta|transient)|"
    r"unserialize)\s*\(", re.IGNORECASE
)
_UPLOAD_RE = re.compile(
    r"\b(?:wp_handle_upload|wp_upload_bits|move_uploaded_file|media_handle_upload|"
    r"get_file_params)\s*\(|\$_FILES\s*\[", re.IGNORECASE
)
_FILE_READ_RE = re.compile(
    r"\b(?:readfile|file_get_contents|fopen)\s*\(", re.IGNORECASE
)
_FILE_DELETE_RE = re.compile(
    r"\b(?:unlink|wp_delete_file)\s*\(", re.IGNORECASE
)
_EXEC_RE = re.compile(
    r"\b(?:eval|assert|exec|shell_exec|system|passthru|proc_open|popen)\s*\(",
    re.IGNORECASE,
)
_AUTH_RE = re.compile(
    r"\b(?:wp_set_auth_cookie|wp_set_current_user)\s*\(", re.IGNORECASE
)
_PRIVILEGE_RE = re.compile(
    r"\b(?:wp_insert_user|wp_update_user|wp_create_user|set_role|add_cap)\s*\(",
    re.IGNORECASE,
)
_SECRET_TOKEN_RE = re.compile(r"\buniqid\s*\(|\bmd5\s*\(\s*uniqid\s*\(", re.IGNORECASE)
_INFO_DISCLOSURE_RE = re.compile(
    r"\b(?:echo|print|printf)\b[^;]*(?:password|secret|token|api[_-]?key)", re.IGNORECASE
)


def _mask_comments(source: str) -> str:
    """Blank PHP comments while retaining offsets and line breaks."""
    chars = list(source)
    i = 0
    quote = ""
    while i < len(source):
        char = source[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in "'\"`":
            quote = char
            i += 1
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            end = len(source) if end < 0 else end + 2
            for pos in range(i, end):
                if chars[pos] not in "\r\n":
                    chars[pos] = " "
            i = end
            continue
        if source.startswith("//", i) or char == "#":
            end = source.find("\n", i)
            end = len(source) if end < 0 else end
            for pos in range(i, end):
                if chars[pos] not in "\r\n":
                    chars[pos] = " "
            i = end
            continue
        i += 1
    return "".join(chars)


def _statement(
    source: str, offset: int, *, line_starts: list[int] | None = None
) -> tuple[str, int]:
    """Return the bounded expression containing a sink and its source line."""
    start = source.rfind("\n", 0, offset) + 1
    left = source.find(";", start, offset)
    if left >= 0:
        start = left + 1
    parens = brackets = braces = 0
    quote = ""
    escaped = False
    end = len(source)
    for pos in range(offset, min(len(source), offset + 12000)):
        char = source[pos]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "'\"`":
            quote = char
        elif char == "(":
            parens += 1
        elif char == ")":
            parens = max(0, parens - 1)
        elif char == "[":
            brackets += 1
        elif char == "]":
            brackets = max(0, brackets - 1)
        elif char == "{":
            braces += 1
        elif char == "}":
            braces = max(0, braces - 1)
        elif char == ";" and parens == brackets == braces == 0:
            end = pos + 1
            break
        elif char == "\n" and pos > offset and parens == brackets == braces == 0:
            end = pos
            break
    line = (
        bisect_right(line_starts, offset)
        if line_starts is not None
        else source.count("\n", 0, offset) + 1
    )
    return source[start:end].strip(), line


def _context(
    source: str, line: int, radius: int = 12, *, lines: list[str] | None = None
) -> str:
    if lines is None:
        lines = source.splitlines()
    start = max(0, line - radius - 1)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def _enclosing_function_start(lines: list[str], line: int) -> int | None:
    idx = line - 1
    while idx >= 0:
        if re.search(r"\bfunction\s+(?:&\s*)?[A-Za-z_]\w*\s*\(", lines[idx]):
            break
        idx -= 1
    if idx < 0:
        return None
    depth = 0
    seen = False
    for j in range(idx, len(lines)):
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            seen = True
        if seen and depth <= 0:
            return idx + 1 if idx + 1 <= line <= j + 1 else None
    return None


def _wide_context(source: str, line: int, *, lines: list[str] | None = None, radius: int = 12) -> tuple[str, int]:
    if lines is None:
        lines = source.splitlines()
    fn_start = _enclosing_function_start(lines, line)
    start = max(0, line - radius - 1)
    if fn_start is not None:
        start = min(start, fn_start - 1)
    start = max(start, (line - 1) - 220)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end]), start + 1


def _candidate_id(class_id: str, rel_file: str, line: int, snippet: str) -> str:
    value = "\0".join((class_id, rel_file, str(line), " ".join(snippet.split())))
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:24]


def _source_for(snippet: str, context: str) -> str:
    match = REQUEST_INPUT_RE.search(snippet)
    if match:
        return match.group(0)
    match = _STORED_SOURCE_RE.search(snippet)
    if match:
        return f"stored:{match.group(0)}"
    match = REQUEST_INPUT_RE.search(context)
    if match:
        return match.group(0)
    match = _STORED_SOURCE_RE.search(context)
    if match:
        return f"stored:{match.group(0)}"
    return "unknown"


def _make_candidate(
    class_id: str,
    rel_file: str,
    line: int,
    snippet: str,
    context: str,
    *,
    source_node: str | None = None,
    intermediates: list[str] | None = None,
    context_start_line: int | None = None,
) -> CandidatePath:
    return CandidatePath(
        id=_candidate_id(class_id, rel_file, line, snippet),
        class_id=class_id,
        engine="builtin",
        canonical_file=rel_file,
        line=line,
        source_node=source_node or _source_for(snippet, context),
        intermediates=intermediates or [],
        sink_node=snippet,
        snippet=snippet,
        context=context,
        metadata={"context_start_line": int(context_start_line) if context_start_line else max(1, line - 12)},
    )


def _eligible(class_id: str, eligible_classes: set[str] | None) -> bool:
    if not eligible_classes:
        return True
    allowed = ELIGIBILITY_ALIASES.get(class_id, frozenset({class_id}))
    return bool(allowed & {item.lower() for item in eligible_classes})


def _iter_matches(pattern: re.Pattern[str], source: str):
    for match in pattern.finditer(source):
        yield match.start()


def _scan_file(
    source: str,
    rel_file: str,
    eligible_classes: set[str] | None,
    wordfence_decjan_mode: bool,
) -> list[CandidatePath]:
    masked = _mask_comments(source)
    line_starts = [0]
    line_starts.extend(match.end() for match in re.finditer("\n", source))
    source_lines = source.splitlines()
    candidates: list[CandidatePath] = []

    def add(class_id: str, offset: int, *, source_node: str | None = None, intermediates: list[str] | None = None) -> None:
        if not _eligible(class_id, eligible_classes):
            return
        snippet, line = _statement(source, offset, line_starts=line_starts)
        if not snippet:
            return
        context, ctx_start = _wide_context(source, line, lines=source_lines)
        candidates.append(
            _make_candidate(
                class_id,
                rel_file,
                line,
                snippet,
                context,
                source_node=source_node,
                intermediates=intermediates,
                context_start_line=ctx_start,
            )
        )

    for offset in _iter_matches(_SQL_RE, masked):
        add("sql_injection", offset)

    for match in _XSS_RE.finditer(masked):
        snippet, line = _statement(source, match.start(), line_starts=line_starts)
        if not snippet:
            continue
        # Literal output is not a taint candidate; variables and calls are.
        tail = snippet[match.end() - match.start():].strip()
        if not re.search(r"\$|\b(?:get_|apply_filters|sprintf|wp_kses|esc_\w+)\w*\s*\(", tail, re.IGNORECASE):
            continue
        context, _ctx_start = _wide_context(source, line, lines=source_lines)
        add("xss", match.start(), source_node=_source_for(snippet, context))

    for match in _INCLUDE_RE.finditer(masked):
        after = source[match.end():]
        dynamic = re.match(r"\s*\(?\s*(?:\$|\{)", after)
        if not dynamic:
            dynamic = re.match(
                r"\s*\(?\s*(?:get_option|get_site_option|get_post_meta|get_user_meta|"
                r"get_param|get_query_params|get_body_params|get_json_params|apply_filters)\s*\(",
                after,
                re.IGNORECASE,
            )
        if dynamic:
            add("local_file_inclusion", match.start())

    for offset in _iter_matches(_OPTION_RE, masked):
        add("arbitrary_options_update", offset)

    for match in _UPLOAD_RE.finditer(masked):
        add("arbitrary_file_upload", match.start())

    for match in _FILE_READ_RE.finditer(masked):
        add("arbitrary_file_read", match.start())

    for match in _FILE_DELETE_RE.finditer(masked):
        add("arbitrary_file_deletion", match.start())

    for match in _EXEC_RE.finditer(masked):
        add("exec", match.start())

    for match in _AUTH_RE.finditer(masked):
        add("auth_bypass", match.start())

    for match in _PRIVILEGE_RE.finditer(masked):
        add("privilege_escalation", match.start())

    for match in _SECRET_TOKEN_RE.finditer(masked):
        snippet, line = _statement(source, match.start(), line_starts=line_starts)
        if re.search(r"\$\w*(?:file|path|name)\w*\s*=", snippet, re.IGNORECASE):
            continue
        if re.search(r"\$\w+\s*=", snippet):
            add("broken_access_control", match.start())

    for match in _INFO_DISCLOSURE_RE.finditer(masked):
        add("info_disclosure", match.start())

    # Return formatting only becomes a candidate when it is in a function that
    # also reads stored/unserialized data; plain sprintf helpers are excluded.
    function_matches = list(_FUNC_RE.finditer(masked))
    for index, function in enumerate(function_matches):
        start = function.start()
        end = function_matches[index + 1].start() if index + 1 < len(function_matches) else len(masked)
        body = masked[start:end]
        stored_source = _STORED_SOURCE_RE.search(body)
        for ret in re.finditer(r"\breturn\s+[^;]*\bsprintf\s*\(", body, re.IGNORECASE | re.DOTALL):
            offset = start + ret.start()
            snippet, line = _statement(source, offset, line_starts=line_starts)
            if not stored_source and not re.search(
                r"\b(?:esc_html|esc_attr|esc_js|esc_url|wp_kses(?:_post)?)\s*\(",
                snippet,
                re.IGNORECASE,
            ):
                continue
            context, ctx_start = _wide_context(source, line, lines=source_lines)
            if _eligible("xss", eligible_classes):
                candidates.append(
                    _make_candidate(
                        "xss",
                        rel_file,
                        line,
                        snippet,
                        context,
                        source_node=(
                            f"stored:{stored_source.group(0)}" if stored_source else "unknown"
                        ),
                        intermediates=["return_sprintf"],
                        context_start_line=ctx_start,
                    )
                )

    # The scanner reports only candidates; deterministic gates decide whether
    # evidence is sufficient to close them. The seasonal scope is enforced by G0.
    _ = wordfence_decjan_mode
    unique: dict[tuple[str, str, int, str], CandidatePath] = {}
    for candidate in candidates:
        key = (candidate.class_id, candidate.canonical_file, candidate.line, candidate.snippet)
        unique.setdefault(key, candidate)
    return list(unique.values())


def scan_workspace_builtin(
    workspace: Path,
    *,
    eligible_classes: set[str] | None = None,
    rel_files: list[str] | None = None,
    wordfence_decjan_mode: bool = False,
    php_texts: dict[str, str] | None = None,
) -> list[CandidatePath]:
    """Scan PHP source files and emit deterministic candidate paths.

    ``rel_files`` limits intrafile scanning to the listed workspace-relative
    paths. An empty list means no changed files, not a full scan.
    """
    root = Path(workspace).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"PHP workspace is not a directory: {root}")
    if rel_files is None:
        files = sorted(path for path in root.rglob("*.php") if path.is_file() and not path.is_symlink())
    else:
        files = []
        for rel in rel_files:
            candidate = (root / rel).resolve()
            try:
                candidate.relative_to(root)
            except ValueError as exc:
                raise ValueError(f"Changed file escapes workspace: {rel!r}") from exc
            if candidate.suffix.lower() == ".php" and candidate.is_file() and not candidate.is_symlink():
                files.append(candidate)
        files = sorted(set(files))

    found: list[CandidatePath] = []
    for path in files:
        rel = canonicalize_path(path.relative_to(root).as_posix())
        # Item 7: shared in-memory text when supplied (keyed by raw rel).
        _raw_rel = path.relative_to(root).as_posix()
        if php_texts is not None and _raw_rel in php_texts:
            source = php_texts[_raw_rel]
        elif php_texts is not None and rel in php_texts:
            source = php_texts[rel]
        else:
            try:
                source = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
        found.extend(
            _scan_file(source, rel, eligible_classes, wordfence_decjan_mode)
        )
    return sorted(found, key=lambda item: (item.class_id, item.canonical_file, item.line, item.id))


__all__ = [
    "ELIGIBILITY_ALIASES",
    "scan_workspace_builtin",
    "canonicalize_path",
    "_FUNC_RE",
    "_RENDER_FN_RE",
    "_SINK_PATTERNS",
    "_VAR_RE",
    "_XSS_STATEMENT_RES",
]