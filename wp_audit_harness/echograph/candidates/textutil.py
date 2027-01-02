"""Lexical helpers for the echograph candidates package.

Verbatim extraction from the former candidates.py monolith (S5):
comment stripping, delimiter matching, argument splitting, function
and entrypoint extraction. No behaviour change.
"""
from __future__ import annotations

import re

# ----------------------------------------------------------------
# Lexical helpers
# ----------------------------------------------------------------

_COMMENT_OR_STRING_RE = re.compile(
    r"'(?:\\[\s\S]|[^'\\])*'?|\"(?:\\[\s\S]|[^\"\\])*\"?|"
    r"/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*|#[^\n]*",
)


def _strip_comment_repl(match: "re.Match[str]") -> str:
    chunk = match.group(0)
    head = chunk[0]
    if head in ("'", '"'):
        return chunk
    if chunk.startswith("/*"):
        return "".join("\n" if c == "\n" else " " for c in chunk)
    return " " * len(chunk)


def strip_comments(text: str) -> str:
    return _COMMENT_OR_STRING_RE.sub(_strip_comment_repl, text)


_QUOTE_SCAN_RE = {
    "'": re.compile(r"\\.|'", re.S),
    '"': re.compile(r'\\\\.|"', re.S),
}
_DELIM_SCAN_CACHE: dict[tuple[str, str], re.Pattern[str]] = {}


def match_delim(text: str, start: int, open_ch: str,
                close_ch: str) -> int:
    """Index just past the matching close, or -1."""
    token_re = _DELIM_SCAN_CACHE.get((open_ch, close_ch))
    if token_re is None:
        token_re = re.compile(
            r"""['"]|[""" + re.escape(open_ch + close_ch) + r"]"
        )
        _DELIM_SCAN_CACHE[(open_ch, close_ch)] = token_re
    depth = 0
    i = start
    while True:
        match = token_re.search(text, i)
        if match is None:
            return -1
        ch = match.group(0)
        i = match.end()
        if ch == "'" or ch == '"':
            quote_re = _QUOTE_SCAN_RE[ch]
            while True:
                qm = quote_re.search(text, i)
                if qm is None:
                    return -1
                i = qm.end()
                if qm.group(0) == ch:
                    break
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i


def _split_top(text: str, sep: str) -> list[str]:
    parts, depth, quote, start = [], 0, None, 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == sep and depth == 0:
            # Avoid splitting .= , ==, =>, ?->, ?? etc.
            nxt = text[i + 1] if i + 1 < len(text) else ""
            prv = text[i - 1] if i > 0 else ""
            if sep == "." and (nxt == "=" or prv.isdigit()
                               and nxt.isdigit()):
                pass
            elif sep == "?" and nxt in ("?", "-", ">"):
                pass
            else:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def split_args(text: str) -> list[str]:
    return _split_top(text, ",")


def string_literal(expr: str) -> str | None:
    match = re.fullmatch(r"\s*(['\"])((?:\\.|(?!\1).)*)\1\s*",
                         expr or "", re.S)
    if not match:
        return None
    return match.group(2).replace("\\'", "'").replace('\\"', '"')


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


# ----------------------------------------------------------------
# Function and registration extraction
# ----------------------------------------------------------------

FUNC_RE = re.compile(
    r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
    r"\s*(?::\s*[?A-Za-z_\\][A-Za-z0-9_\\]*)?\s*\{")


def _class_ranges(text: str) -> list[tuple[int, int, str]]:
    ranges = []
    for match in re.finditer(
            r"\b(?:class|trait)\s+([A-Za-z_][A-Za-z0-9_]*)[^;{]*\{",
            text):
        brace = match.end() - 1
        end = match_delim(text, brace, "{", "}")
        if end != -1:
            ranges.append((brace, end, match.group(1)))
    return ranges


def extract_functions(path: str, text: str) -> list[dict]:
    functions = []
    classes = _class_ranges(text)
    for match in FUNC_RE.finditer(text):
        brace = match.end() - 1
        end = match_delim(text, brace, "{", "}")
        if end == -1:
            continue
        params = []
        param_defaults = {}
        for raw in split_args(match.group(2)):
            var = re.search(r"\$([A-Za-z_][A-Za-z0-9_]*)", raw)
            if var:
                params.append(var.group(1))
                if "=" in raw:
                    param_defaults[var.group(1)] = \
                        raw.split("=", 1)[1].strip()
        owner = None
        for start, stop, class_name in classes:
            if start < match.start() < stop:
                owner = class_name
        functions.append({
            "name": match.group(1), "params": params,
            "param_defaults": param_defaults,
            "body": text[brace + 1:end - 1],
            "body_offset": brace + 1, "file": path,
            "text": text, "class": owner,
        })
    return functions


def parse_callback(expr: str) -> dict:
    expr = (expr or "").strip()
    literal = string_literal(expr)
    if literal:
        if "::" in literal:
            cls, _, method = literal.partition("::")
            return {"name": method, "raw": literal,
                    "class_hint": cls.split("\\")[-1]}
        return {"name": literal, "raw": literal}
    closure = re.match(r"(?:static\s+)?function\s*\(([^)]*)\)"
                       r"\s*(?:use\s*\([^)]*\))?\s*\{", expr)
    if closure:
        brace = closure.end() - 1
        end = match_delim(expr, brace, "{", "}")
        params = [m.group(1) for m in re.finditer(
            r"\$([A-Za-z_][A-Za-z0-9_]*)", closure.group(1))]
        return {"closure_body": expr[brace + 1:end - 1]
                if end != -1 else "", "params": params,
                "raw": "closure"}
    first_class = re.fullmatch(
        r"(?:(\$this(?:->[A-Za-z_]\w*)?)|"
        r"([A-Za-z_][A-Za-z0-9_\\]*)::)"
        r"([A-Za-z_]\w*)\s*\(\s*\.\.\.\s*\)", expr)
    if first_class:
        result = {"name": first_class.group(3),
                  "raw": expr[:120]}
        if first_class.group(1):
            if "->" in first_class.group(1):
                result["object_unknown"] = True
                result["object_property"] = \
                    first_class.group(1).split("->")[-1]
            else:
                result["object_this"] = True
        elif first_class.group(2):
            result["class_hint"] = \
                first_class.group(2).split("\\")[-1]
        return result
    strings = re.findall(r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
                         expr)
    if strings and ("array" in expr or expr.startswith("[")):
        result = {"name": strings[-1], "raw": expr[:120]}
        # array('ClassName', 'method') / array(ClassName::class, ...)
        if len(strings) >= 2 and strings[0] != strings[-1]:
            result["class_hint"] = strings[0]
        cls = re.search(
            r"([A-Za-z_][A-Za-z0-9_\\]*)::class", expr)
        if cls:
            result["class_hint"] = cls.group(1).split("\\")[-1]
        # array($this->prop, 'method'): object class unknown,
        # resolution must not borrow a same-named method.
        prop = re.search(r"\$this->([A-Za-z_]\w*)", expr)
        if prop:
            result["object_unknown"] = True
            result["object_property"] = prop.group(1)
        elif "$this" in expr:
            result["object_this"] = True
        return result
    return {"name": None, "raw": expr[:120]}


AJAX_HOOK_RE = re.compile(
    r"^(wp_ajax_nopriv_|wp_ajax_|admin_post_nopriv_|admin_post_)"
    r"(.+)$")



def _resolve_string_expr(expr: str, text: str) -> str | None:
    """Resolve a namespace/route expression to a literal if the
    same file defines it: literal, concat of literals, variable,
    $this->property, class constant, or define()."""
    expr = (expr or "").strip()
    literal = string_literal(expr)
    if literal is not None:
        return literal
    parts = _split_top(expr, ".")
    if len(parts) > 1:
        resolved = [_resolve_string_expr(part, text)
                    for part in parts]
        if all(part is not None for part in resolved):
            return "".join(resolved)
        return None
    patterns = []
    var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr)
    if var:
        patterns.append(r"\$%s\s*=\s*(['\"])(.*?)\1\s*;"
                        % var.group(1))
    prop = re.fullmatch(
        r"\$this->([A-Za-z_][A-Za-z0-9_]*)", expr)
    if prop:
        patterns.append(
            r"(?:protected|private|public|var)\s+\$%s\s*=\s*"
            r"(['\"])(.*?)\1\s*;" % prop.group(1))
        patterns.append(r"\$this->%s\s*=\s*(['\"])(.*?)\1\s*;"
                        % prop.group(1))
    const = re.fullmatch(
        r"(?:[A-Za-z_][A-Za-z0-9_\\]*::)?"
        r"([A-Z][A-Z0-9_]*)", expr)
    if const:
        patterns.append(r"const\s+%s\s*=\s*(['\"])(.*?)\1\s*;"
                        % const.group(1))
        patterns.append(
            r"define\s*\(\s*['\"]%s['\"]\s*,\s*"
            r"(['\"])(.*?)\1\s*\)" % const.group(1))
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(2)
    return None


def extract_entrypoints(path: str, text: str) -> list[dict]:
    entries = []
    for match in re.finditer(r"\badd_action\s*\(", text):
        paren = match.end() - 1
        end = match_delim(text, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(text[paren + 1:end - 1])
        if len(args) < 2:
            continue
        hook = string_literal(args[0])
        if not hook:
            continue
        hook_match = AJAX_HOOK_RE.match(hook)
        if not hook_match:
            continue
        prefix = hook_match.group(1)
        kind = "ajax" if "ajax" in prefix else "admin_post"
        entries.append({
            "kind": kind, "id": hook,
            "actor": "anonymous" if "nopriv" in prefix
                     else "subscriber",
            "callback": parse_callback(args[1]),
            "file": path, "line": line_of(text, match.start()),
            "offset": match.start(),
        })
    for match in re.finditer(r"\bregister_rest_route\s*\(", text):
        paren = match.end() - 1
        end = match_delim(text, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(text[paren + 1:end - 1])
        if len(args) < 3:
            continue
        namespace = _resolve_string_expr(args[0], text)
        route = _resolve_string_expr(args[1], text)
        ns_label = namespace if namespace is not None else \
            args[0].strip()[:60]
        route_label = route if route is not None else \
            args[1].strip()[:60]
        for endpoint in _rest_endpoint_options(
                args[2], text, match.start()):
            callback_expr = endpoint.get("callback")
            if callback_expr is None:
                continue
            callback_expr = _resolve_callback_expr(
                callback_expr, text, match.start())
            perm_expr = endpoint.get("permission_callback")
            if perm_expr is not None:
                perm_expr = _resolve_callback_expr(
                    perm_expr, text, match.start())
            perm = None
            perm_ref = None
            if perm_expr is not None:
                perm = string_literal(perm_expr) or \
                    perm_expr.strip()[:160]
                perm_ref = parse_callback(perm_expr)
            entries.append({
                "kind": "rest",
                "id": (ns_label.rstrip("/") + "/" +
                       route_label.lstrip("/")),
                "namespace_resolved": namespace is not None,
                "actor": "anonymous" if perm in
                         (None, "__return_true") else "subscriber",
                "permission_callback": perm,
                "permission_callback_ref": perm_ref,
                "permission_callback_expr": perm_expr,
                "methods": endpoint.get("methods"),
                "callback": parse_callback(callback_expr),
                "file": path,
                "line": line_of(text, match.start()),
                "offset": match.start(),
            })
    return entries


def _array_value(options: str, key: str) -> str | None:
    match = re.search(r"['\"]%s['\"]\s*=>" % re.escape(key),
                      options)
    if not match:
        return None
    rest = options[match.end():]
    depth, quote, i = 0, None, 0
    while i < len(rest):
        ch = rest[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        i += 1
    return rest[:i].strip()


# ----------------------------------------------------------------
# REST route option parsing (used by extract_entrypoints)
# ----------------------------------------------------------------

def _rest_endpoint_options(options, text, offset):
    """Endpoint dicts for register_rest_route options: single
    array, list of endpoint arrays, or a shared $args variable
    (with later $args['permission_callback'] mutations)."""
    expr = (options or "").strip()
    overrides = {}
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var:
        assigns = list(re.finditer(
            r"\$" + var.group(1) + r"\s*=(?![=>])\s*",
            text[:offset]))
        if assigns:
            start = assigns[-1].end()
            semi = text.find(";", start)
            if semi != -1:
                expr = text[start:semi].strip()
                for mutation in re.finditer(
                        r"\$" + var.group(1) +
                        r"\s*\[\s*['\"](callback|"
                        r"permission_callback|methods)['\"]\s*\]"
                        r"\s*=(?![=>])\s*([^;]+);",
                        text[semi:offset]):
                    overrides[mutation.group(1)] = \
                        mutation.group(2).strip()
    endpoints = []
    inner = None
    if expr.startswith("[") and expr.endswith("]"):
        inner = expr[1:-1]
    else:
        array_call = re.match(r"array\s*\(", expr)
        if array_call:
            paren = array_call.end() - 1
            end = match_delim(expr, paren, "(", ")")
            if end == len(expr):
                inner = expr[paren + 1:end - 1]
    if inner is not None:
        for entry in split_args(inner):
            value = entry
            key_match = re.match(
                r"\s*(?:(['\"])(.*?)\1|(\d+))\s*=>\s*(.+)$",
                entry, re.S)
            if key_match:
                if key_match.group(2) is not None:
                    continue
                value = key_match.group(4)
            if _array_value(value, "callback") is not None:
                endpoints.append(value)
    if not endpoints:
        endpoints = [expr]
    out = []
    for endpoint in endpoints:
        item = {
            "callback": _array_value(endpoint, "callback"),
            "permission_callback": _array_value(
                endpoint, "permission_callback"),
            "methods": _array_value(endpoint, "methods"),
        }
        if len(endpoints) == 1:
            item.update({key: value for key, value
                         in overrides.items()})
        out.append(item)
    return out


def _resolve_callback_expr(expr, text, offset):
    """Shared callback variable/property assigned in-file."""
    expr = (expr or "").strip()
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    prop = re.fullmatch(r"\$this->([A-Za-z_]\w*)", expr)
    if var:
        pattern = r"\$" + var.group(1) + r"\s*=(?![=>])\s*([^;]+);"
    elif prop:
        pattern = r"\$this->" + prop.group(1) + \
            r"\s*=(?![=>])\s*([^;]+);"
    else:
        return expr
    assigns = list(re.finditer(pattern, text[:offset]))
    if assigns:
        return assigns[-1].group(1).strip()
    assigns = list(re.finditer(pattern, text))
    if len(assigns) == 1:
        return assigns[0].group(1).strip()
    return expr
