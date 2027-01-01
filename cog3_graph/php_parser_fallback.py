"""Zero-dependency pure-Python PHP tokenizer & AST-like surface extractor.

Used automatically when PHP / nikic/php-parser 5.x is not installed, providing
deterministic extraction of symbols, inheritance, hooks, superglobals, and calls
for defensive static program analysis.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


# PHP token regex: order matters (comments/strings before identifiers/symbols).
_TOKEN_RE = re.compile(
    r"""
    (?P<COMMENT_BLOCK>/\*[\s\S]*?\*/)
    | (?P<COMMENT_LINE>(?://|\#(?!\[))[^\r\n]*)
    | (?P<STRING_SINGLE>'(?:\\.|[^'\\])*')
    | (?P<STRING_DOUBLE>"(?:\\.|[^"\\])*")
    | (?P<HEREDOC><<<[ \t]*['"]?[A-Za-z_][A-Za-z0-9_]*['"]?[ \t]*\r?\n[\s\S]*?\n[ \t]*[A-Za-z_][A-Za-z0-9_]*)
    | (?P<VAR>\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)
    | (?P<OBJECT_OP>->|\?->)
    | (?P<DOUBLE_COLON>::)
    | (?P<FAT_ARROW>=>)
    | (?P<BACKSLASH>\\)
    | (?P<IDENT>[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)
    | (?P<NUMBER>\d+(?:\.\d+)?)
    | (?P<BRACE>[{}()])
    | (?P<BRACKET>[\[\]])
    | (?P<PUNCT>[;,=.&|!?:@~+\-*/%<>^])
    | (?P<WS>\s+)
    | (?P<OTHER>.)
    """,
    re.VERBOSE,
)

_PHP_KEYWORDS = frozenset(
    {
        "if", "else", "elseif", "for", "foreach", "while", "do", "switch",
        "case", "return", "new", "echo", "print", "isset", "empty", "unset",
        "array", "list", "match", "try", "catch", "finally", "throw",
        "fn", "function", "class", "trait", "interface", "namespace", "use",
        "extends", "implements", "public", "private", "protected", "static",
        "abstract", "final", "readonly", "const", "var", "global", "yield",
        "clone", "instanceof", "true", "false", "null", "and", "or", "xor",
    }
)

_SUPERGLOBALS = frozenset({"$_GET", "$_POST", "$_REQUEST", "$_FILES"})


@dataclass
class Token:
    kind: str
    value: str
    line: int


def tokenize_php(code: str) -> List[Token]:
    """Tokenize PHP source preserving 1-indexed line numbers, dropping whitespace/comments."""
    tokens: List[Token] = []
    line = 1
    for m in _TOKEN_RE.finditer(code):
        kind = m.lastgroup or "OTHER"
        val = m.group(0)
        if kind not in ("WS", "COMMENT_LINE", "COMMENT_BLOCK"):
            tokens.append(Token(kind=kind, value=val, line=line))
        line += val.count("\n")
    return tokens


def strip_comments_and_strings(code: str) -> str:
    """Blank comments and string literals, preserving offsets/newlines.

    Regex 'parsing' over raw text matches sinks/call names inside comments
    and string literals as if they were code. Callers that scan with regex
    must scan THIS output instead (same line/column layout as `code`).
    """
    out: list[str] = []
    for m in _TOKEN_RE.finditer(code):
        kind = m.lastgroup or "OTHER"
        val = m.group(0)
        if kind in ("COMMENT_BLOCK", "COMMENT_LINE", "STRING_SINGLE", "STRING_DOUBLE", "HEREDOC"):
            out.append("".join("\n" if ch == "\n" else " " for ch in val))
        else:
            out.append(val)
    return "".join(out)


def compute_content_hash_from_bytes(source: bytes) -> str:
    """Canonical file identity: sha256 of RAW BYTES (bridge/Cog3 contract).

    The fallback path previously hashed replacement-char-normalized text
    while the PHP bridge hashed raw bytes -- the same file got two
    identities depending on engine. Always hash raw bytes.
    """
    return hashlib.sha256(source).hexdigest()

def compute_content_hash(code: str) -> str:
    """Hash text via its UTF-8 bytes (raw-byte identity for valid UTF-8)."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def compute_ast_hash_from_tokens(tokens: List[Token]) -> str:
    """Normalized structural hash independent of comments and whitespace."""
    normalized = " ".join(f"{t.kind}:{t.value}" for t in tokens)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _unquote(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def _find_matching(tokens: List[Token], open_idx: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for i in range(open_idx, len(tokens)):
        if tokens[i].value == open_ch:
            depth += 1
        elif tokens[i].value == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return len(tokens) - 1


def _split_top_level_args(tokens: List[Token], start: int, end: int) -> List[List[Token]]:
    """Split tokens[start:end] on top-level commas."""
    args: List[List[Token]] = []
    cur: List[Token] = []
    depth_p = depth_b = depth_c = 0
    for tok in tokens[start:end]:
        v = tok.value
        if v == "(":
            depth_p += 1
        elif v == ")":
            depth_p = max(0, depth_p - 1)
        elif v == "[":
            depth_b += 1
        elif v == "]":
            depth_b = max(0, depth_b - 1)
        elif v == "{":
            depth_c += 1
        elif v == "}":
            depth_c = max(0, depth_c - 1)
        elif v == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
            args.append(cur)
            cur = []
            continue
        cur.append(tok)
    if cur:
        args.append(cur)
    return args


def _render_argument_tokens(tokens: List[Token]) -> str:
    """Keep a deterministic source-like argument expression for semantic evidence."""
    return " ".join(token.value for token in tokens).strip()


def _read_qualified_name(tokens: List[Token], idx: int) -> Tuple[str, int]:
    """Read an identifier possibly prefixed/separated by backslashes."""
    parts: List[str] = []
    i = idx
    while i < len(tokens):
        if tokens[i].kind == "BACKSLASH":
            i += 1
            continue
        if tokens[i].kind == "IDENT":
            parts.append(tokens[i].value)
            i += 1
            if i < len(tokens) and tokens[i].kind == "BACKSLASH":
                continue
            break
        break
    return "\\".join(parts), i


def _prefix_fq(name: str, namespace: str) -> str:
    clean = name.lstrip("\\")
    if not clean:
        return ""
    if name.startswith("\\") or "\\" in clean or not namespace:
        return clean
    return f"{namespace}\\{clean}"


def _extract_string_expr(arg: List[Token]) -> Tuple[str, bool]:
    """Extract literal string or dynamic concat pattern (e.g. wp_ajax_{$action})."""
    if not arg:
        return "", False
    if len(arg) == 1 and arg[0].kind in ("STRING_SINGLE", "STRING_DOUBLE"):
        raw = _unquote(arg[0].value)
        is_dyn = arg[0].kind == "STRING_DOUBLE" and ("$" in raw)
        return raw, is_dyn

    parts: List[str] = []
    is_dyn = False
    for tok in arg:
        if tok.kind in ("STRING_SINGLE", "STRING_DOUBLE"):
            raw = _unquote(tok.value)
            if tok.kind == "STRING_DOUBLE" and "$" in raw:
                is_dyn = True
            parts.append(raw)
        elif tok.kind == "VAR":
            is_dyn = True
            parts.append("{" + tok.value + "}")
        elif tok.value == ".":
            continue
        else:
            is_dyn = True
            parts.append(tok.value)
    return "".join(parts), is_dyn


def _extract_callback(
    arg: List[Token],
    current_class: Optional[str],
    namespace: str,
    file_hash8: str,
) -> Dict[str, Any]:
    """Resolve a WordPress callback argument into a structured dict."""
    if not arg:
        return {"kind": "unknown", "fqname": None, "raw": ""}

    # Closure: function (...) { ... } or static function (...) { ... }
    for idx, tok in enumerate(arg):
        if tok.kind == "IDENT" and tok.value.lower() == "function":
            if "(" in [t.value for t in arg[idx : idx + 3]]:
                start_line = tok.line
                end_line = arg[-1].line
                return {
                    "kind": "closure",
                    "fqname": f"closure::{file_hash8}:{start_line}:{end_line}",
                    "raw": "closure",
                    "start_line": start_line,
                    "end_line": end_line,
                }

    # String function or Class::method
    if len(arg) == 1 and arg[0].kind in ("STRING_SINGLE", "STRING_DOUBLE"):
        val = _unquote(arg[0].value).lstrip("\\")
        if "::" in val:
            return {"kind": "static_method", "fqname": val, "raw": val}
        return {"kind": "function", "fqname": val, "raw": val}

    # Array callback: [ $this, 'method' ] or [ Foo::class, 'method' ] or array('Foo', 'method')
    inner = arg
    if arg[0].value == "[" and arg[-1].value == "]":
        inner = arg[1:-1]
    elif (
        len(arg) >= 4
        and arg[0].kind == "IDENT"
        and arg[0].value.lower() == "array"
        and arg[1].value == "("
        and arg[-1].value == ")"
    ):
        inner = arg[2:-1]

    elems = _split_top_level_args(inner, 0, len(inner))
    if len(elems) == 2:
        target_toks, method_toks = elems[0], elems[1]
        method_name, _ = _extract_string_expr(method_toks)
        cls_name: Optional[str] = None
        if len(target_toks) == 1 and target_toks[0].kind == "VAR":
            if target_toks[0].value == "$this" and current_class:
                cls_name = current_class
            else:
                cls_name = target_toks[0].value
        elif len(target_toks) == 1 and target_toks[0].kind in ("STRING_SINGLE", "STRING_DOUBLE"):
            cls_name = _unquote(target_toks[0].value).lstrip("\\")
        elif target_toks and target_toks[0].kind == "IDENT":
            raw_cls, _ = _read_qualified_name(target_toks, 0)
            if raw_cls in ("self", "static", "__CLASS__") and current_class:
                cls_name = current_class
            else:
                cls_name = _prefix_fq(raw_cls, namespace)
        elif target_toks and target_toks[0].kind == "BACKSLASH":
            raw_cls, _ = _read_qualified_name(target_toks, 0)
            cls_name = raw_cls.lstrip("\\")
        if cls_name and method_name:
            return {
                "kind": "method",
                "fqname": f"{cls_name}::{method_name}",
                "raw": f"{cls_name}::{method_name}",
            }

    raw = " ".join(t.value for t in arg)
    return {"kind": "dynamic", "fqname": None, "raw": raw}


def _extract_array_kv(tokens: List[Token], start: int, end: int) -> Dict[str, List[Token]]:
    """Extract top-level string-keyed entries from a PHP array literal."""
    kv: Dict[str, List[Token]] = {}
    items = _split_top_level_args(tokens, start, end)
    for item in items:
        for i, tok in enumerate(item):
            if tok.kind == "FAT_ARROW" and i == 1 and item[0].kind in ("STRING_SINGLE", "STRING_DOUBLE"):
                key = _unquote(item[0].value)
                kv[key] = item[i + 1 :]
                break
    return kv


def parse_php_file_fallback(file_path: str, code: str, *, source_bytes: bytes | None = None) -> Dict[str, Any]:
    """Parse a PHP file into normalized Cog 3 surface JSON."""
    tokens = tokenize_php(code)
    content_hash = (compute_content_hash_from_bytes(source_bytes)
                    if source_bytes is not None else compute_content_hash(code))
    ast_hash = compute_ast_hash_from_tokens(tokens)
    file_hash8 = content_hash[:8]

    symbols: List[Dict[str, Any]] = []
    inheritance: List[Dict[str, str]] = []
    hooks: List[Dict[str, Any]] = []
    calls: List[Dict[str, Any]] = []
    superglobals: List[Dict[str, Any]] = []
    assignments_by_fq: Dict[str, List[Dict[str, Any]]] = {}
    uses_map: Dict[str, str] = {}

    namespace = ""
    i = 0
    n = len(tokens)

    # Track enclosing class/method/function/closure via brace depth stack
    scope_stack: List[Tuple[int, str, Optional[str], Optional[str]]] = []
    # Tuple: (close_brace_idx, kind['class'|'method'|'function'|'closure'], class_fqname, callable_fqname)

    def current_class() -> Optional[str]:
        for _, kind, cls_fq, _ in reversed(scope_stack):
            if kind in ("class", "trait", "interface") and cls_fq:
                return cls_fq
        return None

    def current_callable() -> Optional[str]:
        for _, kind, _, fn_fq in reversed(scope_stack):
            if kind in ("method", "function", "closure") and fn_fq:
                return fn_fq
        return None

    def scan_body_calls_and_hooks(
        body_start_tok: int,
        body_end_tok: int,
        caller_fq: Optional[str],
        cls_fq: Optional[str],
    ) -> None:
        j = body_start_tok
        while j <= body_end_tok and j < n:
            tok = tokens[j]

            if (
                caller_fq
                and tok.kind == "VAR"
                and j + 1 < body_end_tok
                and tokens[j + 1].value == "="
                and (j + 2 >= body_end_tok or tokens[j + 2].value != "=")
            ):
                end = j + 2
                depth_p = depth_b = depth_c = 0
                while end <= body_end_tok:
                    value = tokens[end].value
                    if value == "(" :
                        depth_p += 1
                    elif value == ")":
                        depth_p = max(0, depth_p - 1)
                    elif value == "[":
                        depth_b += 1
                    elif value == "]":
                        depth_b = max(0, depth_b - 1)
                    elif value == "{":
                        depth_c += 1
                    elif value == "}":
                        depth_c = max(0, depth_c - 1)
                    elif value == ";" and depth_p == depth_b == depth_c == 0:
                        break
                    end += 1
                rhs_tokens = tokens[j + 2:end]
                rhs = _render_argument_tokens(rhs_tokens)
                sanitizer_match = re.search(r"\b([A-Za-z_]\w*)\s*\(", rhs)
                sanitizer_name = sanitizer_match.group(1) if sanitizer_match else ""
                sanitizer_roles = {
                    "absint", "intval", "floatval", "sanitize_text_field", "sanitize_key",
                    "esc_html", "esc_attr", "esc_url", "esc_js", "wp_kses", "wp_kses_post",
                    "wpdb_prepare", "prepare",
                }
                assignments_by_fq.setdefault(caller_fq, []).append(
                    {
                        "target": tok.value.lstrip("$"),
                        "rhs": rhs,
                        "line": tok.line,
                        "is_sanitized": sanitizer_name.lower() in sanitizer_roles,
                        "sanitizer_fqname": sanitizer_name or None,
                    }
                )

            # Superglobal / WP_REST_Request reads
            if tok.kind == "VAR" and tok.value in _SUPERGLOBALS:
                superglobals.append(
                    {"name": tok.value, "line": tok.line, "caller": caller_fq}
                )
            elif tok.kind == "IDENT" and tok.value == "WP_REST_Request":
                superglobals.append(
                    {"name": "WP_REST_Request", "line": tok.line, "caller": caller_fq}
                )

            # Dynamic variable method call: $obj->$method(...)
            if (
                tok.kind == "VAR"
                and j + 3 < n
                and tokens[j + 1].kind == "OBJECT_OP"
                and tokens[j + 2].kind == "VAR"
                and tokens[j + 3].value == "("
            ):
                if caller_fq:
                    close_p = _find_matching(tokens, j + 3, "(", ")")
                    call_args = _split_top_level_args(tokens, j + 4, close_p)
                    calls.append(
                        {
                            "caller": caller_fq,
                            "callee": None,
                            "raw_callee": f"{tok.value}->{tokens[j + 2].value}",
                            "arguments": [_render_argument_tokens(arg) for arg in call_args],
                            "line": tok.line,
                            "is_dynamic_unresolved": True,
                        }
                    )
                j += 3
                continue

            # Instance method call: $obj->method(...) or $this->method(...)
            if (
                tok.kind == "VAR"
                and j + 3 < n
                and tokens[j + 1].kind == "OBJECT_OP"
                and tokens[j + 2].kind == "IDENT"
                and tokens[j + 3].value == "("
            ):
                method_name = tokens[j + 2].value
                close_p = _find_matching(tokens, j + 3, "(", ")")
                call_args = _split_top_level_args(tokens, j + 4, close_p)
                if caller_fq:
                    if tok.value == "$this" and cls_fq:
                        calls.append(
                            {
                                "caller": caller_fq,
                                "callee": f"{cls_fq}::{method_name}",
                                "raw_callee": f"$this->{method_name}",
                                "arguments": [_render_argument_tokens(arg) for arg in call_args],
                                "line": tok.line,
                                "is_dynamic_unresolved": False,
                            }
                        )
                    else:
                        calls.append(
                            {
                                "caller": caller_fq,
                                "callee": None,
                                "raw_callee": f"{tok.value}->{method_name}",
                                "arguments": [_render_argument_tokens(arg) for arg in call_args],
                                "line": tok.line,
                                "is_dynamic_unresolved": method_name == "__call",
                            }
                        )
                j += 3
                continue

            # Static method call: Foo::bar(...), self::bar(...), parent::bar(...)
            if (
                tok.kind == "IDENT"
                and j + 3 < n
                and tokens[j + 1].kind == "DOUBLE_COLON"
                and tokens[j + 2].kind == "IDENT"
                and tokens[j + 3].value == "("
            ):
                target_cls = tok.value
                method_name = tokens[j + 2].value
                if target_cls in ("self", "static") and cls_fq:
                    resolved_cls = cls_fq
                elif target_cls == "parent" and cls_fq:
                    resolved_cls = cls_fq
                    for inh in inheritance:
                        if inh["child"] == cls_fq and inh["kind"] == "extends":
                            resolved_cls = inh["parent"]
                            break
                else:
                    resolved_cls = uses_map.get(target_cls, _prefix_fq(target_cls, namespace))
                close_p = _find_matching(tokens, j + 3, "(", ")")
                call_args = _split_top_level_args(tokens, j + 4, close_p)
                if caller_fq:
                    calls.append(
                        {
                            "caller": caller_fq,
                            "callee": f"{resolved_cls}::{method_name}",
                            "raw_callee": f"{target_cls}::{method_name}",
                            "arguments": [_render_argument_tokens(arg) for arg in call_args],
                            "line": tok.line,
                            "is_dynamic_unresolved": False,
                        }
                    )
                j += 3
                continue

            # Standalone function call & WordPress hook registrations
            if (
                tok.kind == "IDENT"
                and tok.value.lower() not in _PHP_KEYWORDS
                and j + 1 < n
                and tokens[j + 1].value == "("
                and (j == 0 or tokens[j - 1].kind not in ("OBJECT_OP", "DOUBLE_COLON"))
            ):
                fn_name = tok.value
                close_p = _find_matching(tokens, j + 1, "(", ")")
                args = _split_top_level_args(tokens, j + 2, close_p)

                # Check WP hook registration calls
                if fn_name in ("add_action", "add_filter") and len(args) >= 2:
                    hook_name, is_dyn_hook = _extract_string_expr(args[0])
                    cb = _extract_callback(args[1], cls_fq, namespace, file_hash8)
                    if cb["kind"] == "closure":
                        symbols.append(
                            {
                                "fqname": cb["fqname"],
                                "type": "closure",
                                "start_line": cb["start_line"],
                                "end_line": cb["end_line"],
                                "ast_hash": compute_ast_hash_from_tokens(args[1]),
                                "superglobals": [],
                            }
                        )
                    hooks.append(
                        {
                            "api": fn_name,
                            "hook_name": hook_name,
                            "is_dynamic_hook": is_dyn_hook,
                            "callback": cb,
                            "permission_callback": None,
                            "line": tok.line,
                            "source_hash": compute_ast_hash_from_tokens(tokens[j : close_p + 1]),
                            "caller": caller_fq,
                        }
                    )
                elif fn_name == "register_rest_route" and len(args) >= 3:
                    rest_ns, _ = _extract_string_expr(args[0])
                    route, is_dyn_hook = _extract_string_expr(args[1])
                    route_args = args[2]
                    inner = route_args
                    if route_args and route_args[0].value == "[" and route_args[-1].value == "]":
                        inner = route_args[1:-1]
                    elif (
                        len(route_args) >= 4
                        and route_args[0].kind == "IDENT"
                        and route_args[0].value.lower() == "array"
                        and route_args[1].value == "("
                        and route_args[-1].value == ")"
                    ):
                        inner = route_args[2:-1]
                    kv = _extract_array_kv(inner, 0, len(inner))
                    cb = _extract_callback(kv.get("callback", []), cls_fq, namespace, file_hash8)
                    if cb["kind"] == "closure":
                        symbols.append(
                            {
                                "fqname": cb["fqname"],
                                "type": "closure",
                                "start_line": cb["start_line"],
                                "end_line": cb["end_line"],
                                "ast_hash": compute_ast_hash_from_tokens(kv.get("callback", [])),
                                "superglobals": [],
                            }
                        )
                    perm_toks = kv.get("permission_callback", [])
                    perm_str: Optional[str] = None
                    if perm_toks:
                        perm_cb = _extract_callback(perm_toks, cls_fq, namespace, file_hash8)
                        perm_str = perm_cb.get("raw") or None
                    hooks.append(
                        {
                            "api": "register_rest_route",
                            "hook_name": f"{rest_ns.strip('/')}/{route.lstrip('/')}".strip("/"),
                            "is_dynamic_hook": is_dyn_hook,
                            "callback": cb,
                            "permission_callback": perm_str,
                            "line": tok.line,
                            "source_hash": compute_ast_hash_from_tokens(tokens[j : close_p + 1]),
                            "caller": caller_fq,
                        }
                    )
                elif fn_name == "add_shortcode" and len(args) >= 2:
                    tag, is_dyn_hook = _extract_string_expr(args[0])
                    cb = _extract_callback(args[1], cls_fq, namespace, file_hash8)
                    hooks.append(
                        {
                            "api": "add_shortcode",
                            "hook_name": tag,
                            "is_dynamic_hook": is_dyn_hook,
                            "callback": cb,
                            "permission_callback": None,
                            "line": tok.line,
                            "source_hash": compute_ast_hash_from_tokens(tokens[j : close_p + 1]),
                            "caller": caller_fq,
                        }
                    )
                elif fn_name == "register_block_type" and len(args) >= 1:
                    block_name, is_dyn_hook = _extract_string_expr(args[0])
                    cb = {"kind": "unknown", "fqname": None, "raw": ""}
                    if len(args) >= 2:
                        bargs = args[1]
                        inner = bargs[1:-1] if bargs and bargs[0].value == "[" else bargs
                        kv = _extract_array_kv(inner, 0, len(inner))
                        if "render_callback" in kv:
                            cb = _extract_callback(kv["render_callback"], cls_fq, namespace, file_hash8)
                    hooks.append(
                        {
                            "api": "register_block_type",
                            "hook_name": block_name,
                            "is_dynamic_hook": is_dyn_hook,
                            "callback": cb,
                            "permission_callback": None,
                            "line": tok.line,
                            "source_hash": compute_ast_hash_from_tokens(tokens[j : close_p + 1]),
                            "caller": caller_fq,
                        }
                    )

                # Record dynamic dispatch calls explicitly
                if caller_fq:
                    if fn_name in ("call_user_func_array", "call_user_func"):
                        target_cb = (
                            _extract_callback(args[0], cls_fq, namespace, file_hash8)
                            if args
                            else {"fqname": None}
                        )
                        calls.append(
                            {
                                "caller": caller_fq,
                                "callee": target_cb.get("fqname"),
                                "raw_callee": fn_name,
                                "arguments": [_render_argument_tokens(arg) for arg in args],
                                "line": tok.line,
                                "is_dynamic_unresolved": True,
                            }
                        )
                    else:
                        calls.append(
                            {
                                "caller": caller_fq,
                                "callee": fn_name,
                                "raw_callee": fn_name,
                                "arguments": [_render_argument_tokens(arg) for arg in args],
                                "line": tok.line,
                                "is_dynamic_unresolved": False,
                            }
                        )

            j += 1

    # Primary structural pass
    while i < n:
        # Pop ended scopes
        while scope_stack and i > scope_stack[-1][0]:
            scope_stack.pop()

        tok = tokens[i]

        # namespace Foo\Bar;
        if tok.kind == "IDENT" and tok.value.lower() == "namespace":
            ns_name, next_i = _read_qualified_name(tokens, i + 1)
            namespace = ns_name
            i = next_i
            continue

        # File-level use Foo\Bar as Baz; (not trait use inside class)
        if tok.kind == "IDENT" and tok.value.lower() == "use" and not current_class():
            used_fq, next_i = _read_qualified_name(tokens, i + 1)
            if used_fq:
                alias = used_fq.split("\\")[-1]
                if next_i + 1 < n and tokens[next_i].kind == "IDENT" and tokens[next_i].value.lower() == "as":
                    alias = tokens[next_i + 1].value
                    next_i += 2
                uses_map[alias] = used_fq
            i = next_i
            continue

        # Class-level trait use SomeTrait;
        if tok.kind == "IDENT" and tok.value.lower() == "use" and current_class() and not current_callable():
            cls_fq = current_class()
            j = i + 1
            while j < n and tokens[j].value != ";" and tokens[j].value != "{":
                tname, next_j = _read_qualified_name(tokens, j)
                if tname and cls_fq:
                    resolved = uses_map.get(tname, _prefix_fq(tname, namespace))
                    inheritance.append({"child": cls_fq, "parent": resolved, "kind": "use"})
                j = next_j
                if j < n and tokens[j].value == ",":
                    j += 1
                else:
                    break
            i = j + 1
            continue

        # class / trait / interface declaration
        if tok.kind == "IDENT" and tok.value.lower() in ("class", "trait", "interface"):
            # Skip ::class constant fetch
            if i > 0 and tokens[i - 1].kind == "DOUBLE_COLON":
                i += 1
                continue
            sym_type = tok.value.lower()
            if i + 1 < n and tokens[i + 1].kind == "IDENT":
                short_name = tokens[i + 1].value
                fq = _prefix_fq(short_name, namespace)
                start_line = tok.line
                j = i + 2
                # extends / implements
                while j < n and tokens[j].value != "{":
                    if tokens[j].kind == "IDENT" and tokens[j].value.lower() == "extends":
                        p_name, next_j = _read_qualified_name(tokens, j + 1)
                        if p_name:
                            inheritance.append(
                                {
                                    "child": fq,
                                    "parent": uses_map.get(p_name, _prefix_fq(p_name, namespace)),
                                    "kind": "extends",
                                }
                            )
                        j = next_j
                        continue
                    if tokens[j].kind == "IDENT" and tokens[j].value.lower() == "implements":
                        k = j + 1
                        while k < n and tokens[k].value != "{":
                            if_name, next_k = _read_qualified_name(tokens, k)
                            if if_name:
                                inheritance.append(
                                    {
                                        "child": fq,
                                        "parent": uses_map.get(if_name, _prefix_fq(if_name, namespace)),
                                        "kind": "implements",
                                    }
                                )
                            k = next_k
                            if k < n and tokens[k].value == ",":
                                k += 1
                            else:
                                break
                        j = k
                        continue
                    j += 1
                if j < n and tokens[j].value == "{":
                    close_b = _find_matching(tokens, j, "{", "}")
                    end_line = tokens[close_b].line
                    symbols.append(
                        {
                            "fqname": fq,
                            "type": sym_type,
                            "start_line": start_line,
                            "end_line": end_line,
                            "ast_hash": compute_ast_hash_from_tokens(tokens[i : close_b + 1]),
                            "superglobals": [],
                        }
                    )
                    scope_stack.append((close_b, sym_type, fq, None))
                    i = j + 1
                    continue

        # Named function or method declaration
        if tok.kind == "IDENT" and tok.value.lower() == "function":
            if i + 1 < n and tokens[i + 1].kind == "IDENT":
                name = tokens[i + 1].value
                start_line = tok.line
                cls_fq = current_class()
                if cls_fq:
                    fq = f"{cls_fq}::{name}"
                    sym_type = "method"
                else:
                    fq = _prefix_fq(name, namespace)
                    sym_type = "function"
                j = i + 2
                while j < n and tokens[j].value not in ("{", ";"):
                    j += 1
                if j < n and tokens[j].value == "{":
                    close_b = _find_matching(tokens, j, "{", "}")
                    end_line = tokens[close_b].line
                    sg_before = len(superglobals)
                    scan_body_calls_and_hooks(j + 1, close_b - 1, fq, cls_fq)
                    fn_sgs = sorted({s["name"] for s in superglobals[sg_before:]})
                    symbols.append(
                        {
                            "fqname": fq,
                            "type": sym_type,
                            "start_line": start_line,
                            "end_line": end_line,
                            "ast_hash": compute_ast_hash_from_tokens(tokens[i : close_b + 1]),
                            "superglobals": fn_sgs,
                            "assignments": assignments_by_fq.get(fq, []),
                        }
                    )
                    # Record __call magic handler as dynamic dispatch target note
                    i = close_b + 1
                    continue

        i += 1

    # Top-level hook registrations & superglobals outside functions/methods
    # (scan only lines not covered inside symbol bodies)
    covered_ranges = [
        (s["start_line"], s["end_line"])
        for s in symbols
        if s["type"] in ("method", "function", "closure")
    ]

    def is_covered(line: int) -> bool:
        return any(lo <= line <= hi for lo, hi in covered_ranges)

    k = 0
    while k < n:
        tok = tokens[k]
        if is_covered(tok.line):
            k += 1
            continue
        if (
            tok.kind == "IDENT"
            and tok.value in (
                "add_action",
                "add_filter",
                "register_rest_route",
                "add_shortcode",
                "register_block_type",
            )
            and k + 1 < n
            and tokens[k + 1].value == "("
        ):
            close_p = _find_matching(tokens, k + 1, "(", ")")
            scan_body_calls_and_hooks(k, close_p, None, None)
            k = close_p + 1
            continue
        if tok.kind == "VAR" and tok.value in _SUPERGLOBALS:
            superglobals.append({"name": tok.value, "line": tok.line, "caller": None})
        k += 1

    return {
        "engine": "python-fallback-ast",
        "file": file_path,
        "content_hash": content_hash,
        "ast_hash": ast_hash,
        "parse_errors": 0,
        "symbols": symbols,
        "inheritance": inheritance,
        "hooks": hooks,
        "calls": calls,
        "superglobals": superglobals,
        "includes": [],
    }
