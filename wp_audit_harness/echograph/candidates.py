"""Static candidate adapter: options sink family (Phase 10).

Scans in-scope plugin zips for reachable update_option-family
sinks and emits normalized candidates (candidate.schema.json)
for the scope gate and hypothesis compiler.

This is deliberately a recall adapter, not a proof. It resolves
ajax / admin_post / REST registrations to handler bodies across
files, expands one level of helper calls, tracks request taint
through assignments and foreach, and records guards observed
before the sink. Dominance is heuristic: a capability or nonce
check inside an if condition, or a check_*_referer call (which
dies on failure), counts as dominating; a bare assignment does
not. EchoGraph still has to prove reach, control, and effect.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .events import StageTimer
from .models import normalize_plugin_slug

OPTION_SINKS = ("update_option", "add_option",
                "update_site_option", "add_site_option",
                "update_network_option", "add_network_option")
SOURCE_RE = re.compile(
    r"\$_(POST|GET|REQUEST|COOKIE|FILES)\s*"
    r"(?:\[\s*['\"]([^'\"]+)['\"]\s*\])?")
REST_SOURCE_RE = re.compile(
    r"->\s*(get_param|get_json_params|get_body_params|"
    r"get_params)\s*\(\s*(?:['\"]([^'\"]+)['\"])?")
INPUT_RE = re.compile(r"php://input")
SANITIZERS = ("sanitize_text_field", "sanitize_key",
              "sanitize_title", "sanitize_email", "absint",
              "intval", "floatval", "esc_html", "esc_attr",
              "esc_url_raw", "wp_kses_post", "sanitize_textarea_field")
SKIP_DIRS = ("/vendor/", "/node_modules/", "/tests/",
             "/test/", "/languages/")
MAX_PHP_BYTES = 2_000_000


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
# Taint and sink analysis within one body
# ----------------------------------------------------------------

def _strip_selection_indexes(expr: str,
                             tainted: dict[str, str]) -> str:
    """Blank index expressions on untainted bases: choosing
    an element of a server-side array by a tainted index is
    selection, not content control. $saved['list'][$i] does
    not taint; $_POST['x'] and $tainted[$i] still do."""
    out = expr
    for _ in range(4):
        changed = False
        i = 0
        while i < len(out):
            if out[i] != "[":
                i += 1
                continue
            end = match_delim(out, i, "[", "]")
            if end == -1:
                break
            before = out[:i].rstrip()
            base_match = re.search(
                r"\$([A-Za-z_]\w*)$", before)
            base = base_match.group(1) if base_match else None
            chained = before.endswith(("]", ")"))
            if chained or (base and base not in tainted
                           and not base.startswith("_")):
                out = out[:i] + "[]" + out[end:]
                changed = True
                i += 2
            else:
                i = end
        if not changed:
            break
    return out


def _source_of(expr: str, tainted: dict[str, str]) -> str | None:
    expr = _strip_apply_filter_tags(expr)
    expr = _strip_selection_indexes(expr, tainted)
    match = SOURCE_RE.search(expr)
    if match:
        return match.group(2) or match.group(1).lower()
    match = REST_SOURCE_RE.search(expr)
    if match:
        return match.group(2) or "rest_param"
    if INPUT_RE.search(expr):
        return "body"
    for var in re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr):
        if var in tainted:
            return tainted[var]
    return None


def _assignments(body: str) -> list[dict]:
    """Assignments and foreach bindings with offsets."""
    out = []
    for match in re.finditer(
            r"\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?"
            r"\s*(\.?=)(?![=>])\s*([^;]+);", body, re.S):
        out.append({"var": match.group(1),
                    "expr": match.group(3).strip(),
                    "op": match.group(2),
                    "offset": match.start(), "foreach": False})
    for match in re.finditer(
            r"foreach\s*\(\s*(.+?)\s+as\s+"
            r"(?:\$([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*)?"
            r"\$([A-Za-z_][A-Za-z0-9_]*)", body, re.S):
        out.append({"var": match.group(3),
                    "expr": match.group(1).strip(), "op": "as",
                    "offset": match.start(), "foreach": True,
                    "role": "value"})
        if match.group(2):
            out.append({"var": match.group(2),
                        "expr": match.group(1).strip(),
                        "op": "as", "offset": match.start(),
                        "foreach": True, "role": "key"})
    out.sort(key=lambda item: item["offset"])
    return out


def compute_taint(body: str,
                  initial: dict[str, str] | None = None
                  ) -> dict[str, str]:
    tainted = dict(initial or {})
    assignments = [(item["var"], item["expr"])
                   for item in _assignments(body)]
    for _ in range(6):
        changed = False
        for var, expr in assignments:
            if var in tainted:
                continue
            source = _source_of(expr, tainted)
            if source:
                tainted[var] = source
                changed = True
        if not changed:
            break
    return tainted


WRAPPER_FNS = ("sanitize_key", "sanitize_text_field",
               "sanitize_title", "sanitize_textarea_field",
               "wp_unslash", "trim", "strtolower", "strtoupper",
               "strval", "sanitize_option")
CONSTRAINED_FNS = ("absint", "intval", "floatval", "md5",
                   "sha1", "hash", "crc32", "number_format")


def _quoted_strings(expr: str) -> list[str]:
    return re.findall(r"['\"]([^'\"]+)['\"]", expr or "")


def _array_keys_of(expr: str) -> list[str]:
    return re.findall(r"['\"]([^'\"]+)['\"]\s*=>", expr or "")


def _method_return_strings(name: str, functions: dict | None,
                           depth: int = 0,
                           class_hint: str | None = None) -> list[str]:
    """Quoted strings a helper returns, following one level
    of array_keys(self::defaults()) style delegation."""
    if not functions or depth > 2:
        return []
    out: list[str] = []
    candidates = functions.get(name) or []
    if class_hint:
        same_class = [fn for fn in candidates
                      if fn.get("class") == class_hint]
        if same_class:
            candidates = same_class
    for fn in candidates[:2]:
        for match in re.finditer(r"return\s+(.+?);",
                                 fn["body"], re.S):
            expr = match.group(1)
            keys_call = re.search(
                r"array_keys\s*\(\s*(?:[A-Za-z_\\]+::|"
                r"\$this->|self::)?([A-Za-z_]\w*)\s*\(", expr)
            if keys_call:
                subs = functions.get(keys_call.group(1)) or []
                if class_hint:
                    matched = [sub for sub in subs
                               if sub.get("class") == class_hint]
                    if matched:
                        subs = matched
                for sub in subs[:2]:
                    out.extend(_array_keys_of(sub["body"]))
                continue
            if "=>" in expr:
                out.extend(_array_keys_of(expr))
            else:
                out.extend(_quoted_strings(expr))
    return sorted(set(out))


def _resolve_allowlist_expr(expr: str, body: str, offset: int,
                            functions: dict | None,
                            depth: int = 0,
                            class_hint: str | None = None) -> list[str]:
    """Literal keys of an allowlist expression: inline array,
    variable assigned an array or a helper call, direct
    helper call. [] when the set is real but unknown."""
    expr = (expr or "").strip()
    if depth > 3:
        return []
    keys_wrap = re.match(r"array_keys\s*\(", expr)
    if keys_wrap:
        paren = expr.index("(")
        end = match_delim(expr, paren, "(", ")")
        if end != -1:
            inner = split_args(expr[paren + 1:end - 1])
            if inner:
                return _resolve_allowlist_expr(
                    inner[0], body, offset, functions,
                    depth + 1, class_hint)
    if expr.startswith(("array", "[")):
        keys = _array_keys_of(expr)
        return keys if keys else _quoted_strings(expr)
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var:
        prior = [i for i in _assignments(body)
                 if i["var"] == var.group(1)
                 and i["offset"] < offset and not i["foreach"]]
        if prior:
            return _resolve_allowlist_expr(
                prior[-1]["expr"], body, prior[-1]["offset"],
                functions, depth + 1, class_hint)
        return []
    call = re.search(r"(?:[A-Za-z_\\]+::|\$this->|self::|"
                     r"static::)?([A-Za-z_]\w*)\s*\(", expr)
    if call and ("::" in expr or "->" in expr
                 or expr.startswith(call.group(1))):
        return _method_return_strings(call.group(1), functions,
                                      class_hint=class_hint)
    return []


def _check_dominates(body: str, offset: int,
                     needles: list[str]) -> bool:
    return _guard_dominates(body, offset, needles)


def _allowlist_for(var: str, body: str, sink_offset: int,
                   functions: dict | None = None,
                   class_hint: str | None = None):
    """(allowlist, source_expr) if a dominating allowlist
    check constrains $var before the sink, else None.
    A check whose result does not control the sink (no
    terminating negated branch, sink outside the positive
    branch) does not count."""
    head = body[:sink_offset]
    checks = []
    for match in re.finditer(
            r"in_array\s*\(\s*\$%s\b\s*," % re.escape(var),
            head):
        paren = head.index("(", match.start())
        end = match_delim(head, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(head[paren + 1:end - 1])
        if len(args) >= 2:
            checks.append((match.start(), "in_array", args[1]))
    for match in re.finditer(
            r"array_key_exists\s*\(\s*\$%s\b\s*,"
            % re.escape(var), head):
        paren = head.index("(", match.start())
        end = match_delim(head, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(head[paren + 1:end - 1])
        if len(args) >= 2:
            checks.append((match.start(), "array_key_exists",
                           args[1]))
    for match in re.finditer(
            r"isset\s*\(\s*(\$[A-Za-z_]\w*)\s*\[\s*\$%s"
            r"\s*\]" % re.escape(var), head):
        checks.append((match.start(), "isset", match.group(1)))
    for pos, kind, source in checks:
        needles = [kind]
        # $ok = in_array(...); if (!$ok) continue;
        assign = re.search(
            r"\$([A-Za-z_]\w*)\s*=\s*[^;]*$",
            head[:pos])
        if assign:
            needles.append("$" + assign.group(1))
        if _check_dominates(body, sink_offset, needles):
            allowed = _resolve_allowlist_expr(
                source, body, pos, functions,
                class_hint=class_hint)
            return allowed, source.strip()[:80]
    if re.search(r"switch\s*\(\s*\$%s\s*\)"
                 % re.escape(var), head):
        return [], "switch"
    return None


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and \
            match_delim(expr, 0, "(", ")") == len(expr):
        expr = expr[1:-1].strip()
    return expr


def _foreach_key_set(expr: str, body: str, offset: int,
                     tainted: dict, functions) -> list | None:
    """Literal keys of every array assigned to the iterated
    variable before the loop, across branches. None when
    any assignment has unknown or tainted keys. Call keys
    (option_key(...)) count as fixed-but-unknown: they are
    recorded as call: markers, not literal options."""
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr.strip())
    if not var:
        return None
    assigns = [i for i in _assignments(body)
               if i["var"] == var.group(1)
               and i["offset"] < offset and not i["foreach"]]
    if not assigns:
        return None
    keys: list[str] = []
    saw_array = False
    for item in assigns:
        rhs = item["expr"].strip()
        if rhs in ("array()", "[]"):
            continue
        if not rhs.startswith(("array", "[")):
            return None
        saw_array = True
        inner = rhs[rhs.index("(") + 1:-1] \
            if rhs.startswith("array") else rhs[1:-1]
        for entry in split_args(inner):
            if not entry.strip():
                continue
            if "=>" not in entry:
                return None
            key_expr = entry.split("=>", 1)[0].strip()
            literal = string_literal(key_expr)
            if literal is not None:
                keys.append(literal)
            elif re.search(r"\w+\s*\(", key_expr) and \
                    not _source_of(key_expr, tainted):
                keys.append("call:" + key_expr[:60])
            else:
                return None
    return sorted(set(keys)) if saw_array else None


def classify_name_control(expr: str, body: str,
                          tainted: dict[str, str],
                          sink_offset: int,
                          depth: int = 0,
                          seen: frozenset = frozenset(),
                          functions: dict | None = None,
                          filter_registry: list | None = None,
                          file: str | None = None,
                          hierarchy: dict | None = None,
                          class_hint: str | None = None) -> dict:
    """How much of the option name does the attacker control?

    full: the whole name. prefixed/suffixed/embedded: fixed
    text is glued on, so arbitrary options are unreachable.
    allowlisted/constrained: name comes from a fixed set or a
    cast/hash. unknown: taint passes through an unresolved
    transform and needs a manual look.
    """
    expr = _strip_outer_parens(expr or "")
    if depth > 6:
        return {"kind": "unknown", "detail": "depth"}
    head = body[:sink_offset]
    # Allowlist check on any tainted var in the expression.
    for var in re.findall(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr):
        if var in tainted:
            found = _allowlist_for(var, body, sink_offset,
                                   functions, class_hint)
            if found is not None:
                allowed, source = found
                return {"kind": "allowlisted",
                        "allowlist": allowed,
                        "allowlist_source": source,
                        "detail": "$" + var}
    filt = _parse_call_expr(expr)
    if filt and filt[0] == "apply_filters" and \
            len(filt[1]) >= 2:
        tag_expr, value_expr = filt[1][0], filt[1][1]
        matching = _matching_filters(filter_registry, tag_expr)
        if not matching:
            # No registration in this plugin can match the tag:
            # the result is the default value, whatever the
            # (possibly tainted) tag selects among nothing.
            literal = string_literal(_strip_casts(value_expr))
            if literal is not None:
                return {"kind": "allowlisted",
                        "allowlist": [literal],
                        "detail": "unregistered apply_filters "
                                  "default"}
            result = classify_name_control(
                value_expr, body, tainted, sink_offset, depth + 1,
                seen, functions, filter_registry, file,
                hierarchy, class_hint)
            result = dict(result)
            result["detail"] = "unregistered apply_filters " \
                "default: " + result.get("detail", "")
            return result
        literals = _filter_callback_literals(
            filter_registry, tag_expr, functions,
            hierarchy=hierarchy)
        default = string_literal(_strip_casts(value_expr))
        if literals is not None and default is not None:
            return {"kind": "allowlisted",
                    "allowlist": sorted(literals | {default}),
                    "detail": "apply_filters registered "
                              "callbacks return literals"}
        return {"kind": "unknown",
                "detail": "apply_filters with registered "
                          "callback"}
    # Ternary.
    q_parts = _split_top(expr, "?")
    if len(q_parts) == 2 and not expr.startswith("?"):
        cond, rest = q_parts
        branches = _split_top(rest, ":")
        if len(branches) == 2:
            yes, no = branches
            yes_lit, no_lit = string_literal(yes), \
                string_literal(no)
            if yes_lit is not None and no_lit is not None:
                return {"kind": "allowlisted",
                        "allowlist": [yes_lit, no_lit],
                        "detail": "ternary literals"}
            if "in_array" in cond or \
                    "array_key_exists" in cond:
                return {"kind": "allowlisted",
                        "allowlist": _quoted_strings(cond),
                        "detail": "ternary allowlist"}
            branch = yes if _source_of(yes, tainted) else no
            return classify_name_control(
                branch, body, tainted, sink_offset,
                depth + 1, seen, functions, filter_registry, file,
                hierarchy, class_hint)
    # Single variable: follow its last assignment before sink.
    var_match = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr)
    if var_match:
        var = var_match.group(1)
        if var in seen:
            return {"kind": "unknown", "detail": "cycle $" + var}
        prior = [item for item in _assignments(body)
                 if item["var"] == var
                 and item["offset"] < sink_offset]
        if not prior:
            # Helper parameter or unresolved: taint arrived
            # from the caller, assume full until proven else.
            return {"kind": "full", "detail": "$" + var}
        last = prior[-1]
        if last["foreach"]:
            if last.get("role") == "key":
                keys = _foreach_key_set(
                    last["expr"], body, last["offset"],
                    tainted, functions)
                if keys is not None:
                    return {"kind": "allowlisted",
                            "allowlist": keys,
                            "allowlist_source": last["expr"][:80],
                            "detail": "foreach key set"}
            if _source_of(last["expr"], tainted):
                return {"kind": "full",
                        "detail": "foreach " + last.get(
                            "role", "value")}
            return {"kind": "unknown",
                    "detail": "foreach over " + last["expr"][:60]}
        if last["op"] == ".=":
            return {"kind": "prefixed",
                    "fixed_text": "(appended)",
                    "detail": "$" + var + " .="}
        return classify_name_control(
            last["expr"], body, tainted, last["offset"],
            depth + 1, seen | {var}, functions,
            filter_registry, file, hierarchy, class_hint)
    # Direct source.
    if SOURCE_RE.fullmatch(expr) or \
            re.fullmatch(r"\$_[A-Z]+(\[[^\]]*\])+", expr) or \
            REST_SOURCE_RE.search(expr) and \
            expr.rstrip().endswith(")"):
        if not re.search(r"\b(sanitize_|absint|intval)", expr):
            return {"kind": "full", "detail": expr[:60]}
    # Array access: $tainted['name'] is full control,
    # $map[$tainted] is a lookup into a fixed map.
    access = re.fullmatch(
        r"\$([A-Za-z_][A-Za-z0-9_]*)\s*\[(.+)\]", expr, re.S)
    if access:
        base, index = access.group(1), access.group(2)
        if base in tainted:
            return {"kind": "full", "detail": expr[:60]}
        if _source_of(index, tainted):
            return {"kind": "allowlisted", "allowlist": [],
                    "detail": "map lookup " + expr[:60]}
    # Concatenation with fixed text.
    parts = _split_top(expr, ".")
    if len(parts) > 1:
        fixed = []
        tainted_idx = []
        for idx, part in enumerate(parts):
            literal = string_literal(part)
            if literal is not None:
                if literal:
                    fixed.append((idx, literal))
            elif _source_of(part, tainted):
                tainted_idx.append(idx)
            else:
                # Constant or untainted var: fixed but unknown.
                resolved = None
                var_part = re.fullmatch(
                    r"\$([A-Za-z_][A-Za-z0-9_]*)", part)
                if var_part:
                    prior = [i for i in _assignments(body)
                             if i["var"] == var_part.group(1)
                             and i["offset"] < sink_offset]
                    if prior:
                        resolved = string_literal(
                            prior[-1]["expr"])
                fixed.append((idx, resolved if resolved
                              is not None else part[:40]))
        if tainted_idx and fixed:
            first_t, last_t = tainted_idx[0], tainted_idx[-1]
            before = any(idx < first_t for idx, _ in fixed)
            after = any(idx > last_t for idx, _ in fixed)
            kind = "embedded" if before and after else \
                "prefixed" if before else "suffixed"
            return {"kind": kind,
                    "fixed_text": "".join(
                        text for _, text in fixed)[:80],
                    "detail": expr[:80]}
        if tainted_idx:
            return classify_name_control(
                parts[tainted_idx[0]], body, tainted,
                sink_offset, depth + 1, seen, functions,
                filter_registry, file, hierarchy, class_hint)
    # sprintf with a format string.
    sprintf = re.match(r"sprintf\s*\(", expr)
    if sprintf:
        paren = expr.index("(")
        end = match_delim(expr, paren, "(", ")")
        args = split_args(expr[paren + 1:end - 1]) \
            if end != -1 else []
        if args:
            fmt = string_literal(args[0])
            if fmt is not None:
                placeholder = re.search(r"%\d*\$?s", fmt)
                if placeholder:
                    before = fmt[:placeholder.start()]
                    after = fmt[placeholder.end():]
                    if not before and not after:
                        return {"kind": "full",
                                "detail": "sprintf %s"}
                    kind = "embedded" if before and after else \
                        "prefixed" if before else "suffixed"
                    return {"kind": kind, "fixed_text": fmt[:80],
                            "detail": "sprintf"}
            return {"kind": "unknown", "detail": "sprintf"}
    # Double-quoted interpolation with fixed text.
    if expr.startswith('"') and "$" in expr:
        text_only = re.sub(r"\{?\$[A-Za-z_]\w*"
                           r"(\[[^\]]*\])?\}?", "", expr[1:-1])
        if text_only:
            return {"kind": "embedded",
                    "fixed_text": text_only[:80],
                    "detail": "interpolation"}
        return {"kind": "full", "detail": "interpolation"}
    # Casts.
    cast = re.match(r"\(\s*(int|integer|float|double|bool)"
                    r"\s*\)", expr)
    if cast:
        return {"kind": "constrained",
                "detail": "(" + cast.group(1) + ")"}
    cast = re.match(r"\(\s*string\s*\)\s*(.+)$", expr, re.S)
    if cast:
        return classify_name_control(
            cast.group(1), body, tainted, sink_offset,
            depth + 1, seen, functions, filter_registry, file,
            hierarchy, class_hint)
    # Function calls.
    call = re.match(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", expr)
    if call:
        fn = call.group(1)
        paren = expr.index("(")
        end = match_delim(expr, paren, "(", ")")
        args = split_args(expr[paren + 1:end - 1]) \
            if end != -1 else []
        if fn in CONSTRAINED_FNS:
            return {"kind": "constrained", "detail": fn}
        if fn in WRAPPER_FNS and args:
            return classify_name_control(
                args[0], body, tainted, sink_offset,
                depth + 1, seen, functions, filter_registry, file,
                hierarchy, class_hint)
        return {"kind": "unknown", "detail": fn + "()"}
    if "->" in expr or "::" in expr:
        return {"kind": "unknown", "detail": expr[:60]}
    if _source_of(expr, tainted):
        return {"kind": "unknown", "detail": expr[:60]}
    return {"kind": "unknown", "detail": expr[:60]}


TERMINATOR_RE = re.compile(
    r"\b(wp_die|wp_send_json_error|wp_send_json_success|"
    r"wp_send_json|die|exit|return|throw|continue|break)\b")


def _if_blocks(body: str, upto: int):
    """(condition, block_start, block_end, block_text) for ifs
    starting before upto. Block may extend past upto."""
    for match in re.finditer(r"\bif\s*\(", body[:upto]):
        paren = match.end() - 1
        cond_end = match_delim(body, paren, "(", ")")
        if cond_end == -1:
            continue
        cond = body[paren + 1:cond_end - 1]
        idx = cond_end
        while idx < len(body) and body[idx] in " \t\r\n":
            idx += 1
        if idx < len(body) and body[idx] == "{":
            block_end = match_delim(body, idx, "{", "}")
            if block_end == -1:
                continue
            yield cond, idx, block_end, body[idx:block_end]
        else:
            semi = body.find(";", idx)
            if semi == -1:
                continue
            yield cond, idx, semi + 1, body[idx:semi + 1]


def _atom_matches(cond: str, atom: dict,
                  polarity: bool) -> bool:
    if atom.get("polarity", True) != polarity:
        return False
    cond = _strip_casts(cond).lstrip("\\")
    expr = atom.get("expr")
    if expr and _norm_expr(cond) == \
            _norm_expr(expr.lstrip("\\")):
        return True
    needle = atom.get("needle")
    if not needle:
        return False
    if needle.startswith("$"):
        return cond == needle
    # \wp_verify_nonce(...), Settings_Page::can_manage_settings(),
    # $this->user_can_manage(): receiver prefix is not part of
    # the guard identity.
    return bool(re.fullmatch(
        r"(?:.*(?:->|::))?" + re.escape(needle) +
        r"\s*\(.*\)", cond, re.S))


def _comparison_parts(expr):
    expr = _strip_casts(expr or "")
    depth, quote, i = 0, None, 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            if ch == quote and expr[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            for op in ("===", "!==", "==", "!="):
                if expr.startswith(op, i):
                    return (expr[:i].strip(), op,
                            expr[i + len(op):].strip())
        i += 1
    return None


def _is_negated_comparison(cond, atom):
    atom_expr = atom.get("expr")
    if not atom_expr:
        return False
    left = _comparison_parts(cond)
    right = _comparison_parts(atom_expr)
    if not left or not right:
        return False
    negated = {"===": "!==", "!==": "===",
               "==": "!=", "!=": "=="}
    if negated.get(left[1]) != right[1]:
        return False
    same = (_norm_expr(left[0]) == _norm_expr(right[0]) and
            _norm_expr(left[2]) == _norm_expr(right[2]))
    swapped = (_norm_expr(left[0]) == _norm_expr(right[2]) and
               _norm_expr(left[2]) == _norm_expr(right[0]))
    return same or swapped


def _implies_true(cond: str, atom: dict) -> bool:
    """Condition true guarantees the guard atom holds.
    OR requires every branch; AND requires one branch;
    apply_filters(tag, inner) implies inner under the
    default configuration."""
    cond = _strip_casts(cond)
    if not cond:
        return False
    ors = _reg_split_bool(cond, "||")
    if ors:
        return all(_implies_true(part, atom) for part in ors)
    ands = _reg_split_bool(cond, "&&")
    if ands:
        return any(_implies_true(part, atom) for part in ands)
    if cond.startswith("!") and not cond.startswith("!="):
        return _implies_false(cond[1:], atom)
    comp = re.fullmatch(r"(.+?)\s*(===|==|!==|!=)\s*"
                        r"(true|false)", cond, re.S | re.I)
    if comp:
        inner, op, val = comp.group(1), comp.group(2), \
            comp.group(3).lower()
        if (op in ("===", "==") and val == "true") or \
                (op in ("!==", "!=") and val == "false"):
            return _implies_true(inner, atom)
        return _implies_false(inner, atom)
    rev = re.fullmatch(r"(true|false)\s*(===|==|!==|!=)\s*(.+)",
                       cond, re.S | re.I)
    if rev:
        return _implies_true(
            rev.group(3) + " " + rev.group(2) + " " +
            rev.group(1), atom)
    call = _parse_call_expr(cond)
    if call and call[0] == "apply_filters" and len(call[1]) >= 2:
        return _implies_true(call[1][1], atom)
    ternary = re.fullmatch(r"(.+?)\?\s*true\s*:\s*false",
                           cond, re.S | re.I)
    if ternary:
        return _implies_true(ternary.group(1), atom)
    return _atom_matches(cond, atom, True)


def _implies_false(cond: str, atom: dict) -> bool:
    """Condition false guarantees the guard atom holds.
    False OR means every branch false; false AND means at
    least one branch false, so every branch must imply."""
    cond = _strip_casts(cond)
    if not cond:
        return False
    ors = _reg_split_bool(cond, "||")
    if ors:
        return any(_implies_false(part, atom) for part in ors)
    ands = _reg_split_bool(cond, "&&")
    if ands:
        return all(_implies_false(part, atom) for part in ands)
    if cond.startswith("!") and not cond.startswith("!="):
        return _implies_true(cond[1:], atom)
    comp = re.fullmatch(r"(.+?)\s*(===|==|!==|!=)\s*"
                        r"(true|false)", cond, re.S | re.I)
    if comp:
        inner, op, val = comp.group(1), comp.group(2), \
            comp.group(3).lower()
        if (op in ("===", "==") and val == "false") or \
                (op in ("!==", "!=") and val == "true"):
            return _implies_true(inner, atom)
        return _implies_false(inner, atom)
    call = _parse_call_expr(cond)
    if call and call[0] == "apply_filters" and len(call[1]) >= 2:
        return _implies_false(call[1][1], atom)
    ternary = re.fullmatch(r"(.+?)\?\s*false\s*:\s*true",
                           cond, re.S | re.I)
    if ternary:
        return _implies_true(ternary.group(1), atom)
    if _is_negated_comparison(cond, atom):
        return True
    return _atom_matches(cond, atom, False)


def _condition_negated(cond: str, needle: str) -> bool:
    atom = {"kind": "generic", "needle": needle,
            "polarity": True}
    return _implies_false(cond, atom)


def _inside_loop(body: str, offset: int) -> bool:
    """Whether offset is lexically inside a foreach/for/while loop."""
    for match in re.finditer(r"\b(foreach|for|while)\s*\(", body[:offset]):
        paren = body.find("(", match.start())
        close = match_delim(body, paren, "(", ")")
        if close == -1:
            continue
        idx = close
        while idx < len(body) and body[idx] in " \t\r\n":
            idx += 1
        if idx < len(body) and body[idx] == "{":
            end = match_delim(body, idx, "{", "}")
            if end != -1 and idx < offset < end:
                return True
    return False


def _else_block(body: str, block_end: int):
    idx = block_end
    while idx < len(body) and body[idx] in " \t\r\n":
        idx += 1
    if not body.startswith("else", idx):
        return None
    after = idx + 4
    if after < len(body) and (body[after].isalnum() or
                              body[after] == "_"):
        return None
    idx = after
    while idx < len(body) and body[idx] in " \t\r\n":
        idx += 1
    if body.startswith("if", idx):
        return None
    if idx < len(body) and body[idx] == "{":
        end = match_delim(body, idx, "{", "}")
        if end == -1:
            return None
        return idx, end
    semi = body.find(";", idx)
    if semi == -1:
        return None
    return idx, semi + 1


def _guard_dominates(body: str, offset: int,
                     needles: list) -> bool:
    """A guard dominates the sink when the sink sits inside a
    branch whose condition implies the guard, in the else
    branch of a condition whose falsity implies it, or after
    a terminating branch whose falsity implies it. Needles
    may be strings or atom dicts with polarity."""
    atoms = []
    for needle in needles:
        if isinstance(needle, dict):
            atoms.append(needle)
        else:
            atoms.append({"kind": "generic", "needle": needle,
                          "polarity": True})
    for atom in atoms:
        for cond, start, stop, block in _if_blocks(body, offset):
            if start <= offset < stop and \
                    _implies_true(cond, atom):
                return True
            else_span = _else_block(body, stop)
            if else_span and else_span[0] <= offset < \
                    else_span[1] and \
                    _implies_false(cond, atom):
                return True
            loop_exit = re.search(r"\b(continue|break)\b", block)
            ordinary_exit = bool(
                _reg_block_terminates(block) and
                not loop_exit)
            guarded_loop_exit = bool(
                loop_exit and _inside_loop(body, start) and
                _inside_loop(body, offset))
            if offset >= stop and \
                    _implies_false(cond, atom) and \
                    (_same_or_outer_block(body, start, offset) or
                     guarded_loop_exit) and \
                    (ordinary_exit or guarded_loop_exit):
                return True
    return False


def _same_or_outer_block(body, start, offset):
    """True if sink at offset is not in a sibling block that closed
    the if's enclosing block, and the if is either at depth 0 or
    the sink remains within the block enclosing the if (e.g. both
    inside the same foreach). Prevents guards in unrelated helper
    branches (else-branch of a role check) from dominating."""
    if _reg_depth(body, start) == 0:
        return True
    depth_if = _reg_depth(body, start)
    depth_sink = _reg_depth(body, offset)
    # Sink must be at depth >= the if depth (still nested at least as deep)
    # and the path from start to offset must never drop below depth_if-? 
    # Walk braces between start and offset tracking min depth relative.
    d = depth_if
    quote = None
    i = start
    while i < offset:
        ch = body[i]
        if quote:
            if ch == quote and body[i-1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "{":
            d += 1
        elif ch == "}":
            d -= 1
            if d < depth_if:
                return False
        i += 1
    return depth_sink >= depth_if


def _ternary_default_cap(expr):
    expr = _strip_outer_parens((expr or "").strip())
    m = re.match(r"(!?)\s*(empty|isset)\s*\(", expr)
    if m:
        paren = expr.index("(", m.start())
        close = match_delim(expr, paren, "(", ")")
        if close != -1:
            rest = expr[close + 1:].strip()
            if rest.startswith("?"):
                branches = rest[1:]
                depth = 0
                quote = None
                yes = no = None
                for i, ch in enumerate(branches):
                    if quote:
                        if ch == quote:
                            quote = None
                    elif ch in "'\"":
                        quote = ch
                    elif ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        depth -= 1
                    elif ch == ":" and depth == 0:
                        yes, no = branches[:i], branches[i + 1:]
                        break
                if yes is None:
                    return None
                default_is_yes = (m.group(2) == "empty") == (not m.group(1))
                branch = yes if default_is_yes else no
                return string_literal(branch.strip())
    m = re.match(r".+?\?:\s*(.+)$", expr, re.S)
    if m:
        return string_literal(m.group(1).strip())
    return None


_LOW_ROLES = {"subscriber", "customer", "member", "user",
              "authenticated", "anonymous", "visitor", "guest"}


def _literal_string_list(expr):
    expr = _strip_outer_parens((expr or "").strip())
    inner = None
    m = re.match(r"array\s*\(", expr)
    if m:
        paren = expr.index("(")
        if match_delim(expr, paren, "(", ")") == len(expr):
            inner = expr[paren + 1:-1]
    elif expr.startswith("[") and \
            match_delim(expr, 0, "[", "]") == len(expr):
        inner = expr[1:-1]
    if inner is None or not inner.strip():
        return None
    values = []
    for part in split_args(inner):
        if "=>" in part:
            part = part.split("=>", 1)[1]
        value = string_literal(part.strip())
        if value is None:
            return None
        values.append(value)
    return values



def _split_ternary(expr):
    expr = _strip_outer_parens((expr or "").strip())
    depth, quote, qmark = 0, None, None
    for i, ch in enumerate(expr):
        if quote:
            if ch == quote and expr[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0:
            if expr[i + 1:i + 2] in ("?", ">", ":"):
                return None
            qmark = i
            break
    if qmark is None:
        return None
    branches = expr[qmark + 1:]
    depth, quote = 0, None
    for i, ch in enumerate(branches):
        if quote:
            if ch == quote and branches[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            return (expr[:qmark].strip(), branches[:i].strip(),
                    branches[i + 1:].strip())
    return None


def _default_role_list(rhs):
    """Literal default role list from a settings-backed
    assignment: get_option(tag, list),
    isset($s['k']) ? $s['k'] : list, !empty($s['k']) ? $s['k']
    : list, $s['k'] ?? list, or a bare literal list. The
    settings branch must be the same expression the isset /
    empty test guards, so the default is what an unconfigured
    install actually gets."""
    rhs = _strip_outer_parens((rhs or "").strip())
    literal = _literal_string_list(rhs)
    if literal is not None:
        return literal
    call = _parse_call_expr(rhs)
    if call and call[0] == "apply_filters" and len(call[1]) >= 2:
        return _default_role_list(call[1][1])
    if call and call[0] == "get_option" and len(call[1]) >= 2:
        return _literal_string_list(call[1][1])
    depth, quote = 0, None
    for i in range(len(rhs) - 1):
        ch = rhs[i]
        if quote:
            if ch == quote and rhs[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and rhs[i:i + 2] == "??":
            return _literal_string_list(rhs[i + 2:])
    ternary = _split_ternary(rhs)
    if ternary:
        cond, yes, no = ternary
        m = re.fullmatch(
            r"(?:isset|!\s*empty)\s*\((.+)\)", cond, re.S)
        if m and re.sub(r"\s+", "", m.group(1)) == \
                re.sub(r"\s+", "", yes):
            return _literal_string_list(no)
    return None


def _role_access_predicate(body):
    """True when body returns a role from the intersection of
    the current user's roles with an option-backed allowed
    list whose default contains no low role, or false.
    A subscriber therefore gets false under default config:
    saswp_current_user_allowed() shape."""
    if not re.search(r"\b(user_can|current_user_can|"
                     r"wp_get_current_user|get_current_user_id)"
                     r"\s*\(|->roles\b", body):
        return False
    body = re.sub(r"\breturn\s*;", "return false;", body)
    assigns = [(m.group(1), m.group(2).strip())
               for m in re.finditer(
                   r"\$([A-Za-z_]\w*)\s*=\s*(.+?);",
                   body, re.S)]
    returns = [r.strip() for r in
               re.findall(r"return\s+(.+?);", body, re.S)]
    # Only variables actually fed to array_intersect can be
    # the allowed list. Other literal role lists in the body
    # (e.g. $currentuserrole = array('administrator') in a
    # caps fallback branch) must not poison the check.
    intersect_arg_vars = set()
    exprs = [rhs for _var, rhs in assigns] + returns
    for expr in exprs:
        call = _parse_call_expr(expr.strip())
        if call and call[0] == "reset" and call[1]:
            call = _parse_call_expr(call[1][0].strip())
        if not call or call[0] != "array_intersect":
            continue
        for arg in call[1]:
            m = re.fullmatch(r"\$([A-Za-z_]\w*)", arg.strip())
            if m:
                intersect_arg_vars.add(m.group(1))
    roles_vars = set()
    for var in intersect_arg_vars:
        # A reassigned allowed list could widen past the
        # default, so its one assignment must carry it.
        rhs_list = [rhs for v, rhs in assigns if v == var]
        if len(rhs_list) != 1:
            continue
        default = _default_role_list(rhs_list[0])
        if default and not any(
                role.lower() in _LOW_ROLES for role in default):
            roles_vars.add(var)
    if not roles_vars:
        return False

    def is_intersect(expr):
        call = _parse_call_expr(expr.strip())
        if not call or call[0] != "array_intersect":
            return False
        return any(arg.strip() in ("$" + v for v in roles_vars)
                   or arg.strip().lstrip("$") in roles_vars
                   for arg in call[1])

    intersect_vars = {var for var, rhs in assigns
                      if is_intersect(rhs)}
    if not returns or "false" not in returns:
        return False
    saw_role = False
    for ret in returns:
        if ret == "false":
            continue
        m = re.fullmatch(r"reset\s*\(\s*\$(\w+)\s*\)", ret)
        if m and m.group(1) in intersect_vars:
            saw_role = True
            continue
        m = re.fullmatch(r"\$(\w+)\s*\[\s*0\s*\]", ret)
        if m and m.group(1) in intersect_vars:
            saw_role = True
            continue
        call = _parse_call_expr(ret)
        if call and call[0] == "reset" and call[1] and \
                is_intersect(call[1][0]):
            saw_role = True
            continue
        return False
    return saw_role


def _role_access_ternary_cap(expr, functions):
    """allowed() ? cap_by_role(allowed()) : 'manage_options'
    prices at the literal: under default config a subscriber
    is not in the allowed roles, so the predicate is false
    and the literal branch is the one that prices them. The
    other branch is only reachable by an allowed role."""
    if not functions:
        return None
    expr = _strip_outer_parens((expr or "").strip())
    depth, quote, qmark = 0, None, None
    for i, ch in enumerate(expr):
        if quote:
            if ch == quote and expr[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "?" and depth == 0:
            if expr[i + 1:i + 2] in ("?", ">", ":"):
                return None
            qmark = i
            break
    if qmark is None:
        return None
    cond = _strip_outer_parens(expr[:qmark].strip())
    branches = expr[qmark + 1:]
    depth, quote, colon = 0, None, None
    for i, ch in enumerate(branches):
        if quote:
            if ch == quote and branches[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            colon = i
            break
    if colon is None:
        return None
    yes, no = branches[:colon], branches[colon + 1:]
    negated = False
    if cond.startswith("!") and not cond.startswith("!="):
        negated = True
        cond = _strip_outer_parens(cond[1:].strip())
    comp = re.fullmatch(r"(.+?)\s*(===|!==|==|!=)\s*false",
                        cond, re.S | re.I)
    if comp:
        cond = _strip_outer_parens(comp.group(1).strip())
        if comp.group(2) in ("===", "=="):
            negated = not negated
    call = _parse_call_expr(cond)
    if not call:
        return None
    options = functions.get(call[0]) or []
    if not options or len(options) > 4:
        return None
    if not all(_role_access_predicate(fn["body"])
               for fn in options):
        return None
    return string_literal((yes if negated else no).strip())


def _capability_detail(expr: str, symbols: dict | None,
                       functions: dict | None = None,
                       class_hint: str | None = None,
                       _depth: int = 0,
                       bindings: dict | None = None) -> str:
    """Literal cap, resolved property/constant/method cap,
    apply_filters default, or a dynamic: marker scope must
    not treat as above-low."""
    expr = (expr or "").strip()
    expr = re.sub(r"^\(\s*(?:string|strval)\s*\)\s*",
                  "", expr)
    literal = string_literal(expr)
    if literal is not None:
        return literal
    bound_var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr)
    if bound_var and bindings and bound_var.group(1) in bindings \
            and _depth <= 3:
        bound = _capability_detail(
            bindings[bound_var.group(1)], symbols, functions,
            class_hint, _depth + 1, bindings)
        if not bound.startswith("dynamic:"):
            return bound
    # Settings-backed cap with a literal default:
    # empty($s->level) ? 'manage_options' : $s->level,
    # !empty($s->level) ? $s->level : 'manage_options',
    # $s->level ?: 'manage_options'. Default configuration
    # prices at the literal.
    ternary = _ternary_default_cap(expr)
    if ternary is not None:
        return ternary
    # is_multisite() ? 'manage_network_options' : 'manage_options':
    # whichever branch runs, the actor holds one of the two.
    split = _split_ternary(expr)
    if split and _depth <= 3:
        _cond, yes, no = split
        yes_cap = _capability_detail(
            yes, symbols, functions, class_hint, _depth + 1,
            bindings)
        no_cap = _capability_detail(
            no, symbols, functions, class_hint, _depth + 1,
            bindings)
        if not yes_cap.startswith(("dynamic:", "any_of:")) and \
                not no_cap.startswith(("dynamic:", "any_of:")):
            caps = sorted({yes_cap, no_cap})
            return caps[0] if len(caps) == 1 else \
                "any_of:" + "|".join(caps)
    role_access = _role_access_ternary_cap(expr, functions)
    if role_access is not None:
        return role_access
    # apply_filters('trp_settings_capability', 'manage_options')
    filt = re.match(r"apply_filters\s*\(", expr)
    if filt:
        paren = expr.index("(")
        close = match_delim(expr, paren, "(", ")")
        if close != -1:
            args = split_args(expr[paren + 1:close - 1])
            if len(args) >= 2:
                default = string_literal(args[1])
                if default is not None:
                    return default
    # Capability providers: Alg_WC_ATCBL_Admin::cap(),
    # self::cap(), $this->cap(), wpmm_get_capability('x').
    # Resolve only when every return path of every matching
    # definition yields the same literal cap. Any other
    # return shape poisons resolution.
    call = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::|"
        r"\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)?->)"
        r"([A-Za-z_]\w*)\s*\(.*\)"
        r"|([A-Za-z_]\w*)\s*\(.*\)", expr, re.S)
    if call and functions and _depth <= 3:
        name = call.group(2) or call.group(3)
        if name not in ("apply_filters", "current_user_can",
                        "get_option", "sprintf"):
            cls = (call.group(1) or "").split("\\")[-1]
            if cls in ("self", "static", "parent") or \
                    (not cls and expr.startswith("$this->")
                     and expr.count("->") == 1):
                cls = class_hint or ""
            options = functions.get(name) or []
            if cls:
                options = [f for f in options
                           if f.get("class") == cls]
            # Capability provider passthrough:
            # seopress_capability('manage_options', ...) where the
            # provider returns its first parameter, possibly through
            # apply_filters. Prices at the literal argument.
            paren = expr.find("(")
            close = match_delim(expr, paren, "(", ")") \
                if paren != -1 else -1
            call_args = split_args(expr[paren + 1:close - 1]) \
                if close != -1 else []
            first_literal = string_literal(call_args[0]) \
                if call_args else None
            if first_literal and options and len(options) <= 4:
                passthrough = True
                for fn in options:
                    params = fn.get("params") or []
                    if not params:
                        passthrough = False
                        break
                    returns = re.findall(
                        r"return\s+(.+?);", fn["body"], re.S)
                    if not returns:
                        passthrough = False
                        break
                    # Variables holding the filtered parameter:
                    # $newcap = apply_filters('x', $cap, $ctx);
                    filtered_vars = set()
                    for assign in re.finditer(
                            r"\$([A-Za-z_]\w*)\s*=\s*(.+?);",
                            fn["body"], re.S):
                        filt = _parse_call_expr(
                            assign.group(2).strip())
                        if filt and filt[0] == "apply_filters" and \
                                len(filt[1]) >= 2 and \
                                filt[1][1].strip() == \
                                "$" + params[0]:
                            filtered_vars.add(assign.group(1))
                    for ret in returns:
                        ret = ret.strip()
                        if ret == "$" + params[0]:
                            continue
                        if ret.startswith("$") and \
                                ret[1:] in filtered_vars:
                            continue
                        filt = _parse_call_expr(ret)
                        if filt and filt[0] == "apply_filters" and \
                                len(filt[1]) >= 2 and \
                                filt[1][1].strip() == "$" + params[0]:
                            continue
                        passthrough = False
                        break
                    if not passthrough:
                        break
                if passthrough:
                    return first_literal
            values = set()
            unresolved = not options or len(options) > 4
            for fn in options[:4]:
                returns = re.findall(
                    r"return\s+(.+?);", fn["body"], re.S)
                if not returns:
                    unresolved = True
                    continue
                for ret in returns:
                    ret = ret.strip()
                    var = re.fullmatch(r"\$([A-Za-z_]\w*)", ret)
                    if var:
                        rhs = [m.group(1) for m in re.finditer(
                            r"\$" + var.group(1) +
                            r"\s*=\s*(.+?);", fn["body"], re.S)]
                        if len(rhs) == 1:
                            ret = rhs[0].strip()
                    value = _capability_detail(
                        ret, symbols, functions,
                        fn.get("class") or class_hint,
                        _depth + 1)
                    if value.startswith("dynamic:") or \
                            not value:
                        unresolved = True
                    else:
                        values.add(value)
            if not unresolved and len(values) == 1:
                return next(iter(values))
    if symbols:
        prop = re.fullmatch(r"\$this->([A-Za-z_]\w*)", expr)
        if prop and symbols["properties"].get(prop.group(1)):
            return symbols["properties"][prop.group(1)]
        const = re.fullmatch(
            r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::)?"
            r"([A-Z][A-Z0-9_]*)", expr)
        if const:
            cls = (const.group(1) or "").split("\\")[-1]
            by_class = symbols.get("constants_by_class") or {}
            if cls in ("self", "static", "parent"):
                cls = class_hint or ""
            if cls:
                value = by_class.get((cls, const.group(2)))
                if value:
                    return value
            if symbols["constants"].get(const.group(2)):
                return symbols["constants"][const.group(2)]
            values = {v for (c, n), v in by_class.items()
                      if n == const.group(2)}
            if len(values) == 1:
                return next(iter(values))
    return "dynamic:" + expr[:40]


def guards_before(body: str, offset: int,
                  symbols: dict | None = None,
                  functions: dict | None = None,
                  class_hint: str | None = None,
                  filter_registry: list | None = None,
                  hierarchy: dict | None = None) -> list[dict]:
    head = body[:offset]
    guards = []
    for match in re.finditer(r"current_user_can\s*\(", head):
        paren = match.end() - 1
        end = match_delim(head, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(head[paren + 1:end - 1])
        if not args:
            continue
        detail = _capability_detail(args[0], symbols,
                                    functions, class_hint)
        if detail.startswith("dynamic:") and \
                string_literal(args[0].split(".")[0].strip()):
            detail = string_literal(
                args[0].split(".")[0].strip()) + "*"
        atom = {"kind": "capability",
                "expr": body[match.start():end],
                "needle": "current_user_can", "polarity": True}
        variants = _atom_variants(body, atom, upto=offset)
        wrapper = _enclosing_apply_filters(
            body, match.start(), end)
        dominates = _die_short_circuit(
            body, match.start(), end) or any(
                _guard_dominates(body, offset, [variant])
                for variant in variants)
        guard = {"kind": "capability", "detail": detail,
                 "dominates": dominates}
        if wrapper:
            guard["via"] = "apply_filters_capability"
            guard["filter_tag"] = string_literal(
                wrapper["tag_expr"]) or \
                wrapper["tag_expr"].strip()[:80]
            override = _filter_override_true(
                filter_registry, wrapper["tag_expr"],
                functions or {}, symbols, hierarchy)
            if override:
                guard["dominates"] = False
                guard["via"] = "apply_filters_overridden"
                guard["filter_registration"] = override["site"]
        # A cap-name filter whose registered callback returns
        # a literal cap prices at that cap, not the default.
        cap_filter = _parse_call_expr(args[0])
        if cap_filter and cap_filter[0] == "apply_filters" and \
                len(cap_filter[1]) >= 2:
            literals = _filter_callback_literals(
                filter_registry, cap_filter[1][0],
                functions or {}, symbols, hierarchy)
            if literals is not None and len(literals) == 1:
                guard["detail"] = next(iter(literals))
            elif literals:
                guard["detail"] = "dynamic:apply_filters_cap"
        guards.append(guard)
    for fn in ("check_ajax_referer", "check_admin_referer"):
        for match in re.finditer(fn + r"\s*\(", head):
            span = _call_span(body, match.start())
            if not span or not span[1]:
                continue
            detail = _nonce_action_detail(
                span[1][0], body, match.start(), symbols,
                class_hint)
            guards.append({
                "kind": "nonce", "detail": detail,
                "dynamic_action": string_literal(
                    _strip_casts(span[1][0])) is None,
                "dominates": _unconditional_before(
                    body, match.start(), offset)})
    for match in re.finditer(r"wp_verify_nonce\s*\(", head):
        span = _call_span(body, match.start())
        if not span or len(span[1]) < 2:
            continue
        end = span[2]
        detail = _nonce_action_detail(
            span[1][1], body, match.start(), symbols, class_hint)
        atom = {"kind": "nonce",
                "expr": body[match.start():end],
                "needle": "wp_verify_nonce", "polarity": True}
        variants = _atom_variants(body, atom, upto=offset)
        guards.append({
            "kind": "nonce", "detail": detail,
            "dynamic_action": string_literal(
                _strip_casts(span[1][1])) is None,
            "dominates": _die_short_circuit(
                body, match.start(), end) or any(
                    _guard_dominates(body, offset, [variant])
                    for variant in variants)})
    guards.extend(_token_guards_before(
        body, offset, symbols, functions, hierarchy,
        class_hint))
    return _dedupe_guards(guards)


GUARD_NAME_RE = re.compile(
    r"check|verify|guard|auth|permission|nonce|capabilit|"
    r"require|is_admin|can_|allowed|access|token|api_key|"
    r"secret", re.I)


def _resolve_bodies(ref: dict | None, functions: dict,
                    entry_file: str,
                    strict: bool = False,
                    hierarchy: dict | None = None) -> list[dict]:
    if not ref:
        return []
    if ref.get("closure_body") is not None:
        return [{"name": "closure", "params": ref["params"],
                 "body": ref["closure_body"], "body_offset": 0,
                 "file": entry_file, "text": "", "class": None}]
    if not ref.get("name"):
        return []
    options = functions.get(ref["name"]) or []
    hint = ref.get("class_hint")
    if hint:
        exact = [f for f in options if f.get("class") == hint]
        if exact:
            options = exact
        else:
            ancestors = set(_class_ancestors(hierarchy, hint))
            inherited = [f for f in options
                         if f.get("class") in ancestors]
            if inherited:
                options = inherited
            elif strict:
                return []
    same_file = [f for f in options if f["file"] == entry_file]
    if strict:
        # array($this->handler, 'check_permissions') must not
        # borrow an unrelated same-named method, in this file
        # or another. Ambiguity is unresolved, not anonymous.
        # A resolved class hint (registering class, ancestor,
        # trait, typed property) narrows the pool first.
        pool = same_file or options
        if ref.get("object_unknown"):
            pool = options
        if len(pool) == 1:
            return pool
        classes = {f.get("class") for f in pool}
        if len(pool) > 1 and len(classes) == 1 and \
                not ref.get("object_unknown"):
            return pool[:1]
        return []
    if same_file:
        return same_file
    return options[:3]


def _body_capability_guards(body: str, dominates: bool,
                            via: str,
                            symbols: dict | None = None,
                            functions: dict | None = None,
                            class_hint: str | None = None,
                            filter_registry: list | None = None,
                            hierarchy: dict | None = None,
                            require_guarantee: bool = True,
                            bindings: dict | None = None,
                            context: str | None = None,
                            _depth: int = 0
                            ) -> list[dict]:
    guards = []
    for match in re.finditer(r"current_user_can\s*\(", body):
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(body[paren + 1:end - 1])
        if not args:
            continue
        atom = {"kind": "capability",
                "expr": body[match.start():end],
                "needle": "current_user_can", "polarity": True}
        guarantee = any(
            _body_guard_guarantee(body, variant, bindings,
                                  context)
            for variant in _atom_variants(body, atom)) \
            if require_guarantee else True
        guard = {"kind": "capability",
                 "detail": _capability_detail(
                     args[0], symbols, functions, class_hint,
                     bindings=bindings),
                 "dominates": dominates and guarantee,
                 "via": via}
        wrapper = _enclosing_apply_filters(
            body, match.start(), end)
        if wrapper:
            guard["filter_tag"] = string_literal(
                wrapper["tag_expr"]) or \
                wrapper["tag_expr"].strip()[:80]
            override = _filter_override_true(
                filter_registry, wrapper["tag_expr"],
                functions or {}, symbols, hierarchy)
            if override:
                guard["dominates"] = False
                guard["via"] = "apply_filters_overridden"
                guard["filter_registration"] = override["site"]
        guards.append(guard)
    for fn in ("check_ajax_referer", "check_admin_referer"):
        for match in re.finditer(fn + r"\s*\(", body):
            span = _call_span(body, match.start())
            if not span or not span[1]:
                continue
            guards.append({
                "kind": "nonce",
                "detail": _nonce_action_detail(
                    span[1][0], body, match.start(), symbols,
                    class_hint),
                "dominates": dominates and
                _unconditional_before(
                    body, match.start(), len(body)),
                "via": via})
    for match in re.finditer(r"wp_verify_nonce\s*\(", body):
        span = _call_span(body, match.start())
        if not span or len(span[1]) < 2:
            continue
        end = span[2]
        atom = {"kind": "nonce",
                "expr": body[match.start():end],
                "needle": "wp_verify_nonce", "polarity": True}
        guarantee = any(
            _body_guard_guarantee(body, variant, bindings,
                                  context)
            for variant in _atom_variants(body, atom)) \
            if require_guarantee else True
        guards.append({
            "kind": "nonce",
            "detail": _nonce_action_detail(
                span[1][1], body, match.start(), symbols,
                class_hint),
            "dominates": dominates and guarantee,
            "via": via})
    for guard in _token_guards_in_body(
            body, via, symbols, functions, hierarchy,
            class_hint, bindings=bindings, context=context):
        guard = dict(guard)
        guard["dominates"] = dominates and guard["dominates"]
        guards.append(guard)
    # Delegation: permission body calls self::current_user_can()
    # or $this->can_manage(); credit the callee's guards when
    # every true path of this body implies the call.
    if functions and _depth < 3:
        pattern = re.compile(
            r"(?:(\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)?|"
            r"[A-Za-z_][A-Za-z0-9_\\]*)"
            r"\s*(?:->|::)|(?<![\w$>:-]))"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
        for match in pattern.finditer(body):
            name = match.group(2)
            if name not in functions:
                continue
            if name != "current_user_can" and \
                    not GUARD_NAME_RE.search(name):
                continue
            paren = match.end() - 1
            call_end = match_delim(body, paren, "(", ")")
            if call_end == -1:
                continue
            call_args = split_args(body[paren + 1:call_end - 1])
            if name == "current_user_can" and call_args and \
                    call_args[0].strip():
                continue  # direct cap check, handled above
            prefix = match.group(1) or ""
            cls = prefix.split("\\")[-1]
            if prefix.startswith("$this->"):
                cls = _property_class_from_functions(
                    functions, prefix.split("->")[-1],
                    class_hint, hierarchy) or ""
                if not cls:
                    continue
            elif prefix == "$this" or cls in (
                    "self", "static", "parent"):
                cls = class_hint or ""
            elif prefix.startswith("$"):
                continue
            options = list(functions[name])
            if cls:
                allowed = {cls} | set(
                    _class_ancestors(hierarchy, cls)) | set(
                    _class_descendants(hierarchy, cls))
                narrowed = [f for f in options
                            if f.get("class") in allowed]
                if narrowed:
                    options = narrowed
                elif prefix:
                    continue
            if len(options) > 2:
                cap_sets = [set(re.findall(
                    r"current_user_can\s*\(\s*['\"]([a-z_]+)",
                    f["body"])) for f in options]
                if not cap_sets or not all(
                        s == cap_sets[0] and s
                        for s in cap_sets):
                    continue
                options = options[:1]
            call_atom = {"kind": "helper",
                         "expr": body[match.start():call_end],
                         "needle": name, "polarity": True}
            outer = any(
                _body_guard_guarantee(body, variant, bindings,
                                      context)
                for variant in _atom_variants(body, call_atom)) \
                if require_guarantee else True
            for callee in options:
                callee_bindings = _call_bindings(
                    callee, call_args, bindings)
                for guard in _body_capability_guards(
                        callee["body"], dominates=True, via=via,
                        symbols=symbols, functions=functions,
                        class_hint=callee.get("class"),
                        filter_registry=filter_registry,
                        hierarchy=hierarchy,
                        bindings=callee_bindings,
                        context=context, _depth=_depth + 1):
                    guard = dict(guard)
                    guard["dominates"] = bool(
                        dominates and outer and
                        guard["dominates"])
                    guard["delegated_via"] = name
                    guards.append(guard)
    return guards


def _guard_helper_guards(body: str, offset: int,
                         functions: dict | None,
                         file: str | None = None,
                         symbols: dict | None = None,
                         class_hint: str | None = None,
                         filter_registry: list | None = None,
                         hierarchy: dict | None = None,
                         context: str | None = None
                         ) -> list[dict]:
    """Guards enforced by a helper the handler calls first,
    e.g. $this->verify_request() that dies on failure, or
    if (!$this->can_manage()) return;. A predicate helper
    whose return is ignored enforces nothing; an enforcing
    helper must be called unconditionally."""
    if not functions:
        return []
    head = body[:offset]
    guards = []
    for match in re.finditer(
            r"(?:(\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)?|"
            r"[A-Za-z_][A-Za-z0-9_\\]*)"
            r"\s*(?:->|::)|(?<![\w$>:-]))"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", head):
        name = match.group(2)
        if name in OPTION_SINKS or name not in functions:
            continue
        if not GUARD_NAME_RE.search(name):
            continue
        paren = match.end() - 1
        call_end = match_delim(body, paren, "(", ")")
        if call_end == -1:
            continue
        prefix = match.group(1) or ""
        cls = prefix.split("\\")[-1]
        unknown_receiver = prefix.startswith("$") and \
            not prefix.startswith("$this")
        if unknown_receiver:
            # Global singleton receiver, e.g.
            # $wpgmza->isUserAllowedToEdit(). Class unknown;
            # resolution below requires a unique definition or
            # agreement across definitions.
            cls = ""
        elif prefix.startswith("$this->"):
            cls = _property_class_from_functions(
                functions, prefix.split("->")[-1],
                class_hint, hierarchy) or ""
            if not cls:
                continue
        elif prefix == "$this" or cls in ("self", "static",
                                          "parent"):
            cls = class_hint or ""
        options = list(functions[name])
        if cls:
            allowed = {cls} | set(
                _class_ancestors(hierarchy, cls)) | set(
                _class_descendants(hierarchy, cls))
            narrowed = [f for f in options
                        if f.get("class") in allowed]
            if narrowed:
                options = narrowed
            elif prefix:
                continue
        same = [f for f in options if f["file"] == file] \
            if file else []
        helpers = same or options[:2]
        if unknown_receiver:
            helpers = options[:4]
            if len(options) > 1:
                cap_sets = [set(re.findall(
                    r"current_user_can\s*\(\s*['\"]([a-z_]+)",
                    f["body"])) for f in options]
                if not cap_sets or not all(
                        s == cap_sets[0] and s for s in cap_sets):
                    continue
        elif not same and len(options) > 1:
            cap_sets = [set(re.findall(
                r"current_user_can\s*\(\s*['\"]([a-z_]+)",
                f["body"])) for f in options]
            if not cap_sets or not all(
                    s == cap_sets[0] and s for s in cap_sets):
                continue
        call_atom = {"kind": "helper",
                     "expr": body[match.start():call_end],
                     "needle": name, "polarity": True}
        predicate_context = any(
            _guard_dominates(body, offset, [variant])
            for variant in _atom_variants(
                body, call_atom, upto=offset))
        for helper in helpers:
            helper_body = helper["body"]
            dies = bool(re.search(
                r"wp_die|wp_send_json_error|check_ajax_referer|"
                r"check_admin_referer|\bdie\b|\bexit\b",
                helper_body))
            enforcing_context = dies and \
                _unconditional_before(
                    body, match.start(), offset)
            call_args = split_args(
                body[paren + 1:call_end - 1])
            for guard in _body_capability_guards(
                    helper_body, dominates=True, via=name,
                    symbols=symbols, functions=functions,
                    class_hint=helper.get("class"),
                    filter_registry=filter_registry,
                    hierarchy=hierarchy,
                    bindings=_call_bindings(helper, call_args),
                    context=context):
                guard = dict(guard)
                guard["dominates"] = bool(
                    guard["dominates"] and
                    (predicate_context or enforcing_context))
                guards.append(guard)
    return guards


def _permission_guards(entry: dict, functions: dict,
                       symbols: dict | None = None,
                       texts: dict | None = None,
                       filter_registry: list | None = None,
                       hierarchy: dict | None = None):
    """Resolve a REST permission_callback. Returns
    (guards, actor_override, unresolved). A shared callback
    resolves through the registering class; a body with a
    return-true bypass does not dominate, and the actor is
    anonymous when that bypass needs no login."""
    perm = entry.get("permission_callback")
    if perm in (None, "__return_true"):
        return [], None, False
    expr = entry.get("permission_callback_expr") or ""
    guards = _body_capability_guards(
        expr, True, "permission_callback", symbols, functions,
        filter_registry=filter_registry, hierarchy=hierarchy,
        require_guarantee=False)
    if guards:
        # Inline closure / expression permission callbacks:
        # re-price with the return-path guarantee when the
        # expression is a closure body.
        ref = entry.get("permission_callback_ref") or {}
        if ref.get("closure_body") is None:
            return guards, None, False
        guards = []
    bodies = _resolve_bodies(
        entry.get("permission_callback_ref"), functions,
        entry["file"], strict=True, hierarchy=hierarchy)
    if not bodies:
        return [], None, True
    actor = None
    for body in bodies:
        guards.extend(_body_capability_guards(
            body["body"], True, "permission_callback",
            symbols, functions,
            class_hint=body.get("class"),
            filter_registry=filter_registry,
            hierarchy=hierarchy, context="rest"))
    if len(bodies) == 1:
        only = bodies[0]["body"]
        dominating = [guard for guard in guards
                      if guard["dominates"]]
        if not dominating:
            for ret_offset, returned in _return_exprs(only):
                is_true = returned.lower() == "true" or (
                    _parse_call_expr(returned) and
                    _parse_call_expr(returned)[0] ==
                    "__return_true")
                if not is_true:
                    continue
                gated = False
                for cond, start_b, stop_b, block in _if_blocks(
                        only, ret_offset + 1):
                    if start_b <= ret_offset < stop_b and                             re.search(
                                r"is_user_logged_in|"
                                r"current_user_can|"
                                r"wp_verify_nonce|"
                                r"check_ajax_referer|hash_equals",
                                cond):
                        gated = True
                if not gated:
                    actor = "anonymous"
    return guards, actor, False


def _dedupe_guards(guards: list[dict]) -> list[dict]:
    seen, unique = set(), []
    for guard in guards:
        key = (guard["kind"], guard["detail"],
               guard["dominates"], guard.get("via"),
               guard.get("exposure"),
               guard.get("fails_closed"))
        if key not in seen:
            seen.add(key)
            unique.append(guard)
    return unique


def _symbol_table(files: dict[str, str]) -> dict:
    """Plugin-wide constants and property defaults, only
    when unambiguous, plus class-scoped constants so two
    classes defining CAP_MANAGE differently do not poison
    each other."""
    constants: dict[str, set] = {}
    properties: dict[str, set] = {}
    by_class: dict[tuple, set] = {}
    for raw in files.values():
        text = strip_comments(raw)
        classes = _class_ranges(text)

        def owner(pos):
            found = None
            for start, stop, name in classes:
                if start < pos < stop:
                    found = name
            return found

        for match in re.finditer(
                r"const\s+([A-Z][A-Z0-9_]*)\s*=\s*"
                r"(['\"])(.*?)\2\s*;", text):
            constants.setdefault(match.group(1), set()).add(
                match.group(3))
            cls = owner(match.start())
            if cls:
                by_class.setdefault(
                    (cls, match.group(1)), set()).add(
                        match.group(3))
        for match in re.finditer(
                r"define\s*\(\s*['\"]([A-Z][A-Z0-9_]*)['\"]"
                r"\s*,\s*(['\"])(.*?)\2\s*\)", text):
            constants.setdefault(match.group(1), set()).add(
                match.group(3))
        for match in re.finditer(
                r"(?:protected|private|public|var)\s+"
                r"\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
                r"(['\"])(.*?)\2\s*;", text):
            properties.setdefault(match.group(1), set()).add(
                match.group(3))
    unique = lambda table: {k: next(iter(v)) for k, v in
                            table.items() if len(v) == 1}
    return {"constants": unique(constants),
            "properties": unique(properties),
            "constants_by_class": unique(by_class)}


def _resolve_option_name(name_expr: str, body: str, text: str,
                         offset: int,
                         symbols: dict | None,
                         filter_registry: list | None = None,
                         functions: dict | None = None,
                         file: str | None = None,
                         hierarchy: dict | None = None
                         ) -> str | None:
    filt = _parse_call_expr(name_expr)
    if filt and filt[0] == "apply_filters" and \
            len(filt[1]) >= 2:
        if not _matching_filters(filter_registry, filt[1][0],
                                 symbols):
            return _resolve_option_name(
                filt[1][1], body, text, offset, symbols,
                filter_registry, functions, file, hierarchy)
        literals = _filter_callback_literals(
            filter_registry, filt[1][0], functions or {},
            symbols, hierarchy)
        default = string_literal(_strip_casts(filt[1][1]))
        if literals is not None and default is not None and \
                len(literals | {default}) == 1:
            return default
        return None
    literal = _resolve_string_expr(name_expr, text)
    if literal is not None:
        return literal
    var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)",
                       name_expr.strip())
    if var:
        prior = [item for item in _assignments(body)
                 if item["var"] == var.group(1)
                 and item["offset"] < offset]
        if prior:
            return string_literal(prior[-1]["expr"])
        return None
    if symbols:
        prop = re.fullmatch(r"\$this->([A-Za-z_][A-Za-z0-9_]*)",
                            name_expr.strip())
        if prop:
            return symbols["properties"].get(prop.group(1))
        const = re.fullmatch(
            r"(?:[A-Za-z_][A-Za-z0-9_\\]*::)?"
            r"([A-Z][A-Z0-9_]*)", name_expr.strip())
        if const:
            return symbols["constants"].get(const.group(1))
    return None


def analyze_body(body: str, file: str, text: str,
                 body_offset: int,
                 initial_taint: dict[str, str] | None = None,
                 functions: dict | None = None,
                 symbols: dict | None = None,
                 class_hint: str | None = None,
                 filter_registry: list | None = None,
                 hierarchy: dict | None = None,
                 context: str | None = None
                 ) -> list[dict]:
    """Option sink findings in one handler/helper body."""
    tainted = compute_taint(body, initial_taint)
    has_source = bool(SOURCE_RE.search(body)
                      or REST_SOURCE_RE.search(body)
                      or INPUT_RE.search(body) or initial_taint)
    if not has_source:
        return []
    findings = []
    pattern = re.compile(r"\b(%s)\s*\(" % "|".join(OPTION_SINKS))
    for match in pattern.finditer(body):
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(body[paren + 1:end - 1])
        if len(args) < 2:
            continue
        name_expr, value_expr = args[0], args[1]
        name_source = _source_of(name_expr, tainted)
        value_source = _source_of(value_expr, tainted)
        option_name = _resolve_option_name(
            name_expr, body, text, match.start(), symbols,
            filter_registry, functions, file, hierarchy)
        name_control = None
        if name_source:
            sink_arg, source_path = 0, name_source
            name_control = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            confidence = {"full": 0.85, "unknown": 0.6,
                          "prefixed": 0.55, "suffixed": 0.55,
                          "embedded": 0.55,
                          "allowlisted": 0.35,
                          "constrained": 0.35}.get(
                              name_control["kind"], 0.5)
        elif value_source:
            sink_arg, source_path = 1, value_source
            confidence = 0.8 if option_name else 0.65
            probe = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            if probe["kind"] == "allowlisted":
                name_control = probe
        else:
            sink_arg = None
            source_path = next(iter(tainted.values()), "request")
            confidence = 0.4
            probe = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions,
                filter_registry=filter_registry, file=file,
                hierarchy=hierarchy, class_hint=class_hint)
            if probe["kind"] == "allowlisted":
                name_control = probe
        sanitizers = [fn for fn in SANITIZERS
                      if re.search(r"\b%s\s*\(" % fn, body)]
        findings.append({
            "sink_target": match.group(1),
            "site": "%s:%d" % (file, line_of(
                text, body_offset + match.start())),
            "sink_arg": sink_arg,
            "option_name": option_name,
            "source_path": source_path,
            "confidence": confidence,
            "name_control": name_control,
            "guards": _dedupe_guards(
                guards_before(body, match.start(), symbols,
                              functions, class_hint,
                              filter_registry, hierarchy)
                + _guard_helper_guards(
                    body, match.start(), functions, file,
                    symbols, class_hint, filter_registry,
                    hierarchy, context=context)),
            "sanitizers": sanitizers,
            "name_expr": name_expr[:120],
            "value_expr": value_expr[:120],
        })
    return findings


# ----------------------------------------------------------------
# Plugin scan
# ----------------------------------------------------------------

def slug_version_from_filename(filename: str,
                               installs: dict) -> tuple[str, str]:
    stem = Path(filename).name
    if stem.endswith(".zip"):
        stem = stem[:-4]
    normalized = {}
    for raw_slug, value in installs.items():
        try:
            slug = normalize_plugin_slug(raw_slug)
        except ValueError:
            continue
        normalized[slug] = value
    stem_lower = stem.lower()
    for slug in sorted(normalized, key=len, reverse=True):
        if stem_lower == slug:
            return slug, "unknown"
        if stem_lower.startswith(slug + "."):
            return slug, stem[len(slug) + 1:]
        if stem_lower.startswith(slug + "-"):
            tail = stem[len(slug) + 1:]
            if re.match(r"^\d", tail):
                return slug, tail
    return stem, "unknown"


# Phase 15.7: guard semantics that were producing false positives.
#
# Five shapes, one principle: price the guard that actually runs.
# 1. apply_filters('tag', current_user_can(...)) is a capability
#    guard under the default configuration, in either polarity,
#    unless the plugin itself registers a callback for that tag
#    that provably returns true.
# 2. apply_filters(dynamic_tag, 'fixed') as a sink name is the
#    fixed default when no registration in the plugin can match
#    the tag; taint in the tag selects a callback, it is not
#    content. A registered matching callback keeps it unknown
#    (or allowlisted when every callback return is a literal).
# 3. A nonce minted only behind an above-low capability (menu
#    cap, dominating cap check, admin-only caller chain) is not
#    obtainable by a subscriber, so nonce_only pricing is wrong.
# 4. A loose comparison against a header value is typed: headers
#    are strings, so == against a non-empty server-side secret
#    cannot be juggled with int/array/null tricks. It still
#    fails open when the secret may be empty/false, so that
#    proof is required.
# 5. Strict token comparisons and hash_equals are guards, in the
#    handler, in a guard helper, and in a shared REST
#    permission_callback. Shared callbacks resolve through the
#    registering class (ancestors, traits, typed properties),
#    not by bare method name across unrelated classes.
#
# Every kill is proof-shaped: an unproven variant (empty-secret
# hash_equals, frontend-minted nonce, hardcoded token, loose
# POST comparison, return-true bypass in a permission body)
# stays in the frontier with a guard_state naming why.

_LOW_CAPS_157 = {"read", "level_0", "level_1", "access_admin",
                 "view_woocommerce_reports"}
_MENU_CAP_INDEX = {
    "add_menu_page": 2, "add_submenu_page": 3,
    "add_options_page": 2, "add_management_page": 2,
    "add_theme_page": 2, "add_plugins_page": 2,
    "add_users_page": 2, "add_dashboard_page": 2,
    "add_posts_page": 2, "add_media_page": 2,
    "add_pages_page": 2, "add_comments_page": 2,
    "add_links_page": 2,
}
_MENU_CALLBACK_INDEX = {
    "add_menu_page": 4, "add_submenu_page": 5,
    "add_options_page": 4, "add_management_page": 4,
    "add_theme_page": 4, "add_plugins_page": 4,
    "add_users_page": 4, "add_dashboard_page": 4,
    "add_posts_page": 4, "add_media_page": 4,
    "add_pages_page": 4, "add_comments_page": 4,
    "add_links_page": 4,
}
_FRONTEND_HOOKS = {
    "wp_enqueue_scripts", "wp_head", "wp_footer", "wp_body_open",
    "template_redirect", "wp", "wp_loaded", "init",
    "plugins_loaded", "rest_api_init", "login_enqueue_scripts",
    "login_head", "wp_print_scripts", "wp_print_styles",
    "get_header", "get_footer", "loop_start", "the_content",
}
_CREDENTIAL_RE = re.compile(
    r"token|secret|api[_-]?key|apikey|password|passwd|auth|salt|"
    r"private[_-]?key|credential|access[_-]?key|psk|hmac|"
    r"signing[_-]?key|signature[_-]?key", re.I)


def _norm_expr(expr):
    return re.sub(r"\s+", "", (expr or "").strip())


def _strip_casts(expr):
    expr = _strip_outer_parens((expr or "").strip())
    expr = re.sub(r"^\(\s*(?:string|strval|bool|boolean)\s*\)\s*",
                  "", expr)
    return _strip_outer_parens(expr.strip())


def _call_span(text, start):
    """(name, args, end) for a call whose name starts at start."""
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                     text[start:])
    if not match:
        return None
    paren = start + match.end() - 1
    end = match_delim(text, paren, "(", ")")
    if end == -1:
        return None
    return match.group(1), split_args(text[paren + 1:end - 1]), end


def _parse_call_expr(expr):
    """(name, args) when expr is exactly one plain function call."""
    expr = _strip_casts(expr)
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", expr)
    if not match:
        return None
    paren = match.end() - 1
    end = match_delim(expr, paren, "(", ")")
    if end != len(expr):
        return None
    return match.group(1), split_args(expr[paren + 1:end - 1])


def _enclosing_apply_filters(body, start, end):
    """Span/tag of an apply_filters call whose value argument
    contains [start, end), or None."""
    for match in re.finditer(r"\bapply_filters\s*\(", body[:start]):
        paren = match.end() - 1
        close = match_delim(body, paren, "(", ")")
        if close == -1 or close < end:
            continue
        args = split_args(body[paren + 1:close - 1])
        if len(args) < 2:
            continue
        # The guarded predicate must sit in the value argument,
        # not in the tag or an extra argument.
        inner = body[paren + 1:close - 1]
        value_at = inner.find(args[1])
        if value_at == -1:
            continue
        value_start = paren + 1 + value_at
        if value_start <= start and \
                end <= value_start + len(args[1]):
            return {"start": match.start(), "end": close,
                    "tag_expr": args[0], "value_expr": args[1]}
    return None


def _die_short_circuit(body, start, end):
    """`guard || wp_die();` / `!guard && wp_die();`, including
    through an apply_filters wrapper around the guard."""
    span = _enclosing_apply_filters(body, start, end)
    span_start = span["start"] if span else start
    span_end = span["end"] if span else end
    after = body[span_end:span_end + 80]
    if re.match(r"\s*(\|\||or)\s*(wp_send_json_error|"
                r"wp_send_json_success|wp_send_json|wp_die|"
                r"die|exit)\b", after):
        return True
    stmt_start = max(body.rfind(";", 0, span_start),
                     body.rfind("{", 0, span_start),
                     body.rfind("}", 0, span_start))
    before = body[stmt_start + 1:span_start]
    if "!" in before and re.match(
            r"\s*(&&|and)\s*(wp_send_json_error|"
            r"wp_send_json_success|wp_send_json|wp_die|"
            r"die|exit)\b", after):
        return True
    return False


def _unconditional_before(body, call_offset, sink_offset):
    """A statement-level call that runs on every path to the
    sink: not inside an if block the sink is outside of, and
    not short-circuited by && / || / ternary in its statement."""
    if call_offset >= sink_offset:
        return False
    for cond, start, stop, block in _if_blocks(body, call_offset):
        if start <= call_offset < stop and \
                not (start <= sink_offset < stop):
            return False
    stmt_start = max(body.rfind(";", 0, call_offset),
                     body.rfind("{", 0, call_offset),
                     body.rfind("}", 0, call_offset))
    before = body[stmt_start + 1:call_offset]
    if re.search(r"(&&|\|\||\?|if\s*\()", before):
        return False
    return True


def _nested_function_spans(body):
    spans = []
    for match in re.finditer(
            r"\bfunction\s*(?:[A-Za-z_]\w*)?\s*\([^)]*\)"
            r"\s*(?:use\s*\([^)]*\))?\s*(?::\s*[^{;]+)?\{",
            body):
        brace = match.end() - 1
        end = match_delim(body, brace, "{", "}")
        if end != -1:
            spans.append((match.start(), end))
    return spans


def _return_exprs(body):
    nested = _nested_function_spans(body)
    out = []
    for match in re.finditer(r"\breturn\b\s*([^;]*);", body):
        if any(start <= match.start() < stop
               for start, stop in nested):
            continue
        out.append((match.start(), match.group(1).strip()))
    return out


def _class_descendants(hierarchy, cls):
    if not hierarchy or not cls:
        return []
    children = {}
    for child, parent in (hierarchy.get("parents") or {}).items():
        children.setdefault(parent, []).append(child)
    for child, traits in (hierarchy.get("traits") or {}).items():
        for trait in traits or []:
            children.setdefault(trait, []).append(child)
    seen, queue = [], [cls]
    while queue:
        current = queue.pop(0)
        for nxt in children.get(current) or []:
            if nxt not in seen and nxt != cls:
                seen.append(nxt)
                queue.append(nxt)
    return seen


def _property_class_from_functions(functions, prop,
                                   class_hint=None,
                                   hierarchy=None):
    """$this->api = new Api() assignments, scoped to the
    registering class family when known."""
    if not functions or not prop:
        return None
    allowed = None
    if class_hint:
        allowed = {class_hint} | set(
            _class_ancestors(hierarchy, class_hint)) | set(
            _class_descendants(hierarchy, class_hint))
    classes = set()
    pattern = re.compile(
        r"\$this->" + re.escape(prop) +
        r"\s*=(?![=>])\s*new\s+([A-Za-z_][A-Za-z0-9_\\]*)\s*\(")
    for lst in functions.values():
        for fn in lst:
            if allowed is not None and \
                    fn.get("class") not in allowed:
                continue
            for match in pattern.finditer(fn["body"]):
                classes.add(match.group(1).split("\\")[-1])
    return next(iter(classes)) if len(classes) == 1 else None


def _nonce_action_detail(expr, body, offset, symbols=None,
                         class_hint=None):
    expr = _strip_casts(expr or "")
    literal = string_literal(expr)
    if literal == "-1":
        return "-1"
    if literal is not None:
        return literal
    parts = _split_top(expr, ".")
    if len(parts) > 1:
        first = string_literal(parts[0])
        if first is not None:
            if all(string_literal(part) is not None
                   for part in parts):
                return "".join(string_literal(part)
                               for part in parts)
            return first + "*"
        # A runtime-derived action is not a proof that the nonce
        # action is never minted elsewhere in the plugin.
        return "dynamic:" + expr[:60]
    prop = re.fullmatch(r"\$this->([A-Za-z_]\w*)", expr)
    if prop and symbols:
        value = symbols["properties"].get(prop.group(1))
        if value:
            return value
    const = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::)?([A-Z][A-Z0-9_]*)",
        expr)
    if const and symbols:
        cls = (const.group(1) or "").split("\\")[-1]
        if cls in ("self", "static", "parent"):
            cls = class_hint or ""
        by_class = symbols.get("constants_by_class") or {}
        if cls and by_class.get((cls, const.group(2))):
            return by_class[(cls, const.group(2))]
        if symbols["constants"].get(const.group(2)):
            return symbols["constants"][const.group(2)]
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var:
        assign = _last_assignment(body, var.group(1), offset)
        if assign:
            return _nonce_action_detail(
                assign["expr"], body, assign["offset"],
                symbols, class_hint)
    return "dynamic:" + expr[:60]


def _atom_variants(body, atom, upto=None):
    """Atom plus assigned-variable forms: $can = <atom expr>;
    and $cannot = !<atom expr>; used later in a condition."""
    variants = [atom]
    expr = atom.get("expr")
    if not expr:
        return variants
    for item in _assignments(body):
        if upto is not None and item["offset"] >= upto:
            continue
        rhs = item["expr"]
        if _implies_true(rhs, atom):
            variants.append({"kind": atom["kind"],
                             "needle": "$" + item["var"],
                             "polarity": True})
        elif _implies_false(rhs, atom):
            variants.append({"kind": atom["kind"],
                             "needle": "$" + item["var"],
                             "polarity": False})
    return variants



def _call_bindings(fn, call_args, outer_bindings=None):
    """Param -> argument expression, falling back to the
    declared default; outer bindings substitute $var args."""
    bindings = {}
    defaults = fn.get("param_defaults") or {}
    for index, param in enumerate(fn.get("params") or []):
        if index < len(call_args) and call_args[index].strip():
            expr = call_args[index].strip()
        elif param in defaults:
            expr = defaults[param]
        else:
            continue
        var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr)
        if var and outer_bindings and \
                var.group(1) in outer_bindings:
            expr = outer_bindings[var.group(1)]
        bindings[param] = expr
    return bindings


def _expr_truth(expr, bindings=None):
    """True/False when an expression is a known literal or a
    bound parameter, else None."""
    expr = _strip_casts((expr or "").strip())
    lowered = re.sub(r"\s+", "", expr.lower())
    if lowered in ("null", "false", "0", "''", '""',
                   "array()", "[]"):
        return False
    if lowered == "true" or re.fullmatch(r"[1-9][0-9]*", lowered):
        return True
    if string_literal(expr):
        return True
    if re.match(r"(?:array\s*\(|\[)", expr) and \
            len(expr) > 2:
        return True
    var = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", expr)
    if var and bindings and var.group(1) in bindings:
        return _expr_truth(bindings[var.group(1)], bindings)
    return None


def _known_truth(cond, bindings=None, context=None):
    """Truth of a condition in a web entrypoint context:
    bound parameters, DOING_AJAX by entry kind, cron/WP-CLI
    false, core function existence true."""
    cond = _strip_casts((cond or "").strip())
    if not cond:
        return None
    ors = _reg_split_bool(cond, "||")
    if ors:
        values = [_known_truth(part, bindings, context)
                  for part in ors]
        if any(v is True for v in values):
            return True
        if all(v is False for v in values):
            return False
        return None
    ands = _reg_split_bool(cond, "&&")
    if ands:
        values = [_known_truth(part, bindings, context)
                  for part in ands]
        if any(v is False for v in values):
            return False
        if all(v is True for v in values):
            return True
        return None
    if cond.startswith("!") and not cond.startswith("!="):
        inner = _known_truth(cond[1:], bindings, context)
        return None if inner is None else not inner
    truth = _expr_truth(cond, bindings)
    if truth is not None:
        return truth
    empty = re.fullmatch(r"empty\s*\((.+)\)", cond, re.S)
    if empty:
        inner = _expr_truth(empty.group(1), bindings)
        return None if inner is None else not inner
    isset = re.fullmatch(r"isset\s*\((.+)\)", cond, re.S)
    if isset:
        inner = _expr_truth(isset.group(1), bindings)
        if inner is False:
            return False
        return None
    defined = re.fullmatch(
        r"defined\s*\(\s*['\"]([A-Z_]+)['\"]\s*\)", cond)
    if defined:
        name = defined.group(1)
        if name == "DOING_AJAX":
            return context == "ajax"
        if name in ("WP_CLI", "DOING_CRON"):
            return False
        return None
    if cond in ("DOING_AJAX", "\\DOING_AJAX"):
        return context == "ajax"
    if cond in ("WP_CLI", "DOING_CRON"):
        return False
    if re.fullmatch(r"\\?wp_doing_cron\s*\(\s*\)", cond):
        return False
    exists = re.fullmatch(
        r"function_exists\s*\(\s*['\"]([a-z_]+)['\"]\s*\)",
        cond)
    if exists and exists.group(1) in (
            "wp_verify_nonce", "current_user_can", "wp_die",
            "check_ajax_referer"):
        return True
    return None


def _enclosing_conds(body, offset):
    out = []
    for cond, start, stop, block in _if_blocks(body, offset + 1):
        if start <= offset < stop:
            out.append((cond, False))
        else_span = _else_block(body, stop)
        if else_span and else_span[0] <= offset < else_span[1]:
            out.append((cond, True))
    return out


def _dead_offset(body, offset, bindings=None, context=None):
    for cond, in_else in _enclosing_conds(body, offset):
        known = _known_truth(cond, bindings, context)
        if known is False and not in_else:
            return True
        if known is True and in_else:
            return True
    return False


def _is_error_return(expr):
    return bool(re.match(
        r"new\s+\\?WP_Error\s*\(", (expr or "").strip()))


def _cache_return_proven(body, expr, variants, bindings=None,
                         context=None):
    """return $loader->user_can_manage; where every assignment
    to that property in the body is false, dead in context, or
    dominated by the guard atom."""
    prop = re.search(r"->([A-Za-z_][A-Za-z0-9_]*)$",
                     (expr or "").strip())
    if not prop:
        return False
    assigns = list(re.finditer(
        r"->" + re.escape(prop.group(1)) +
        r"\s*=(?![=>])\s*([^;]+);", body))
    if not assigns:
        return False
    for assign in assigns:
        value = assign.group(1).strip()
        if _expr_truth(value, bindings) is False:
            continue
        if _dead_offset(body, assign.start(), bindings, context):
            continue
        if any(_implies_true(value, variant)
               for variant in variants):
            continue
        if any(_guard_dominates(body, assign.start(), [variant])
               for variant in variants):
            continue
        if any(_implies_true(cond, variant)
               for cond, in_else in
               _enclosing_conds(body, assign.start())
               if not in_else
               for variant in variants):
            continue
        return False
    return True


def _body_guard_guarantee(body, atom, bindings=None,
                          context=None):
    """True when every true-return path of a predicate body
    implies the guard atom, or a negated guard branch exits
    before the end of an enforcing body. A return-true bypass
    anywhere poisons the guarantee."""
    returns = _return_exprs(body)
    variants = _atom_variants(body, atom)
    saw_true_path = False
    for offset, expr in returns:
        if _dead_offset(body, offset, bindings, context):
            continue
        if not expr or _reg_expr_never_true(expr) or \
                _is_error_return(expr):
            continue
        saw_true_path = True
        if any(_implies_true(expr, variant)
               for variant in variants):
            continue
        if _cache_return_proven(body, expr, variants,
                                bindings, context):
            continue
        if any(_guard_dominates(body, offset, [variant])
               for variant in variants):
            continue
        return False
    if saw_true_path:
        return True
    # Enforcing body: no true return; the guard must dominate
    # the end of the body, possibly inside the branch that
    # bound parameters / context select.
    if any(_guard_dominates(body, len(body), [variant])
           for variant in variants):
        return True
    for cond, start, stop, block in _if_blocks(body, len(body)):
        known = _known_truth(cond, bindings, context)
        else_span = _else_block(body, stop)
        if known is False and else_span:
            else_text = body[else_span[0]:else_span[1]].strip()
            if else_text.startswith("{") and \
                    else_text.endswith("}"):
                else_text = else_text[1:-1]
            if any(_guard_dominates(else_text, len(else_text),
                                    [variant])
                   for variant in variants):
                return True
        if known is True:
            block_text = block.strip()
            if block_text.startswith("{") and \
                    block_text.endswith("}"):
                block_text = block_text[1:-1]
            if any(_guard_dominates(block_text, len(block_text),
                                    [variant])
                   for variant in variants):
                return True
    return False


# ----------------------------------------------------------------
# Filter registry: which add_filter tags can match a call site
# ----------------------------------------------------------------

def _tag_pattern(expr, symbols=None):
    expr = _strip_casts(expr)
    literal = string_literal(expr)
    if literal is not None:
        return {"literal": literal, "prefix": literal,
                "suffix": literal, "dynamic": False}
    parts = _split_top(expr, ".")
    if len(parts) > 1:
        prefix = string_literal(parts[0]) or ""
        suffix = string_literal(parts[-1]) or ""
        if all(string_literal(part) is not None
               for part in parts):
            joined = "".join(string_literal(part)
                              for part in parts)
            return {"literal": joined, "prefix": joined,
                    "suffix": joined, "dynamic": False}
        return {"literal": None, "prefix": prefix,
                "suffix": suffix, "dynamic": True}
    interp = re.fullmatch(r'"([^"$]*)(?:\$[^"]*)?([^"$]*)"', expr)
    if interp and "$" in expr:
        return {"literal": None, "prefix": interp.group(1),
                "suffix": interp.group(2), "dynamic": True}
    if symbols:
        const = re.fullmatch(
            r"(?:[A-Za-z_][A-Za-z0-9_\\]*::)?([A-Z][A-Z0-9_]*)",
            expr)
        if const and symbols["constants"].get(const.group(1)):
            value = symbols["constants"][const.group(1)]
            return {"literal": value, "prefix": value,
                    "suffix": value, "dynamic": False}
    return {"literal": None, "prefix": "", "suffix": "",
            "dynamic": True, "unresolved": True}


def _patterns_can_match(left, right):
    if left.get("unresolved") or right.get("unresolved"):
        return True
    if left["literal"] is not None and \
            right["literal"] is not None:
        return left["literal"] == right["literal"]
    if left["literal"] is not None:
        value = left["literal"]
        return value.startswith(right["prefix"]) and \
            value.endswith(right["suffix"]) and \
            len(value) >= len(right["prefix"]) + \
            len(right["suffix"])
    if right["literal"] is not None:
        return _patterns_can_match(right, left)
    prefix_ok = left["prefix"].startswith(right["prefix"]) or \
        right["prefix"].startswith(left["prefix"])
    suffix_ok = left["suffix"].endswith(right["suffix"]) or \
        right["suffix"].endswith(left["suffix"])
    return prefix_ok and suffix_ok


def _class_hierarchy(texts):
    parents, traits = {}, {}
    for text in texts.values():
        for match in re.finditer(
                r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)"
                r"(?:\s+extends\s+([A-Za-z_][A-Za-z0-9_\\]*))?"
                r"[^;{]*\{", text):
            name = match.group(1)
            if match.group(2):
                parents[name] = match.group(2).split("\\")[-1]
            brace = match.end() - 1
            end = match_delim(text, brace, "{", "}")
            if end == -1:
                continue
            body = text[brace:end]
            used = []
            for use in re.finditer(
                    r"(?m)^\s*use\s+([A-Za-z_][A-Za-z0-9_\\]*"
                    r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_\\]*)*)\s*;",
                    body):
                used.extend(part.strip().split("\\")[-1]
                            for part in use.group(1).split(","))
            if used:
                traits[name] = used
    return {"parents": parents, "traits": traits}


def _class_ancestors(hierarchy, cls):
    if not hierarchy or not cls:
        return []
    seen, queue = [], [cls]
    while queue:
        current = queue.pop(0)
        for nxt in [hierarchy["parents"].get(current)] + \
                list(hierarchy["traits"].get(current) or []):
            if nxt and nxt not in seen and nxt != cls:
                seen.append(nxt)
                queue.append(nxt)
    return seen


def _property_class_hints(texts):
    hints = {}
    for text in texts.values():
        for match in re.finditer(
                r"\$this->([A-Za-z_]\w*)\s*=\s*new\s+"
                r"([A-Za-z_][A-Za-z0-9_\\]*)\s*\(", text):
            hints.setdefault(match.group(1), set()).add(
                match.group(2).split("\\")[-1])
        for match in re.finditer(
                r"(?:private|protected|public)\s+"
                r"([A-Z][A-Za-z0-9_\\]*)\s+\$([A-Za-z_]\w*)\s*;",
                text):
            hints.setdefault(match.group(2), set()).add(
                match.group(1).split("\\")[-1])
    return {name: next(iter(values))
            for name, values in hints.items()
            if len(values) == 1}


def _normalize_callback_ref(ref, registration_class=None,
                            hierarchy=None, property_classes=None):
    if not ref:
        return ref
    ref = dict(ref)
    hint = ref.get("class_hint")
    if ref.get("object_this") and registration_class:
        ref["class_hint"] = registration_class
    elif hint in ("self", "static") and registration_class:
        ref["class_hint"] = registration_class
    elif hint == "parent" and registration_class and hierarchy:
        parent = hierarchy["parents"].get(registration_class)
        if parent:
            ref["class_hint"] = parent
    if ref.get("object_property") and property_classes:
        cls = property_classes.get(ref["object_property"])
        if cls:
            ref["class_hint"] = cls
            ref.pop("object_unknown", None)
    return ref


def _filter_registrations(texts, functions, hierarchy=None,
                          property_classes=None):
    registry = []
    for path, text in texts.items():
        for match in re.finditer(r"\badd_filter\s*\(", text):
            paren = match.end() - 1
            end = match_delim(text, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(text[paren + 1:end - 1])
            if len(args) < 2:
                continue
            enclosing = _reg_enclosing(functions, path,
                                       match.start())
            ref = _normalize_callback_ref(
                parse_callback(args[1]),
                enclosing.get("class") if enclosing else None,
                hierarchy, property_classes)
            registry.append({
                "tag_expr": args[0],
                "pattern": _tag_pattern(args[0]),
                "callback_expr": args[1],
                "callback_ref": ref,
                "file": path,
                "site": "%s:%d" % (path,
                                   line_of(text, match.start())),
            })
    return registry


_FILTER_REGISTRY_CACHE = {}


def _filter_registry_for_texts(texts, functions):
    key = (tuple(sorted(texts)),
           hash(tuple(texts[path] for path in sorted(texts))))
    if key not in _FILTER_REGISTRY_CACHE:
        if len(_FILTER_REGISTRY_CACHE) > 8:
            _FILTER_REGISTRY_CACHE.clear()
        _FILTER_REGISTRY_CACHE[key] = _filter_registrations(
            texts, functions, _class_hierarchy(texts),
            _property_class_hints(texts))
    return _FILTER_REGISTRY_CACHE[key]


def _matching_filters(registry, tag_expr, symbols=None):
    if not registry:
        return []
    pattern = _tag_pattern(tag_expr, symbols)
    return [reg for reg in registry
            if _patterns_can_match(pattern, reg["pattern"])]


def _callback_return_values(ref, functions, file,
                            hierarchy=None):
    """Set of literal return values when every return path of
    the callback is a literal / __return_* helper, else None."""
    if not ref:
        return None
    name = ref.get("name")
    specials = {"__return_true": True, "__return_false": False,
                "__return_zero": 0,
                "__return_empty_string": "",
                "__return_empty_array": []}
    if name in specials:
        return {specials[name]}
    bodies = _resolve_bodies(ref, functions, file, strict=True,
                             hierarchy=hierarchy)
    if not bodies:
        return None
    values = set()
    for body in bodies:
        returns = []
        for match in re.finditer(r"\breturn\b\s*([^;]*);",
                                 body["body"]):
            if _reg_depth(body["body"], match.start()) != 0:
                continue
            returns.append(match.group(1).strip())
        if not returns:
            return None
        for expr in returns:
            literal = string_literal(expr)
            if literal is not None:
                values.add(literal)
            elif expr.lower() in ("true", "false"):
                values.add(expr.lower() == "true")
            elif re.fullmatch(r"-?\d+", expr):
                values.add(int(expr))
            else:
                call = _parse_call_expr(expr)
                if call and call[0] in specials:
                    values.add(specials[call[0]])
                else:
                    return None
    return values


def _filter_override_true(registry, tag_expr, functions,
                          symbols=None, hierarchy=None):
    """Plugin-registered callback that provably returns true
    for a capability filter tag: the wrapper is not a guard."""
    for reg in _matching_filters(registry, tag_expr, symbols):
        values = _callback_return_values(
            reg["callback_ref"], functions, reg["file"],
            hierarchy)
        if values == {True}:
            return reg
    return None


def _filter_callback_literals(registry, tag_expr, functions,
                              symbols=None, hierarchy=None):
    """Literal string returns across matching callbacks, or
    None when any matching callback is unresolved."""
    matching = _matching_filters(registry, tag_expr, symbols)
    if not matching:
        return None
    values = set()
    for reg in matching:
        returned = _callback_return_values(
            reg["callback_ref"], functions, reg["file"],
            hierarchy)
        if returned is None or not all(
                isinstance(value, str) for value in returned):
            return None
        values.update(returned)
    return values


def _strip_apply_filter_tags(expr):
    """Blank apply_filters tag arguments for taint purposes:
    the callback receives the value and extra args, never the
    tag as content."""
    out = expr or ""
    for _ in range(6):
        changed = False
        for match in re.finditer(r"\bapply_filters\s*\(", out):
            paren = match.end() - 1
            end = match_delim(out, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(out[paren + 1:end - 1])
            if len(args) < 2:
                continue
            replacement = "apply_filters('', " + \
                ", ".join(args[1:]) + ")"
            out = out[:match.start()] + replacement + out[end:]
            changed = True
            break
        if not changed:
            break
    return out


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


# ----------------------------------------------------------------
# Token guards
# ----------------------------------------------------------------

def _unwrap_token_expr(expr):
    expr = _strip_casts(expr)
    for _ in range(6):
        call = _parse_call_expr(expr)
        if call and call[0] in ("trim", "sanitize_text_field",
                                "wp_unslash", "strval",
                                "sanitize_key") and call[1]:
            expr = _strip_casts(call[1][0])
            continue
        coalesce = _split_top(expr, "?")
        if len(coalesce) > 1 and "??" in expr:
            left = expr.split("??", 1)[0].strip()
            expr = _strip_casts(left)
            continue
        ternary = re.fullmatch(r"(.+?)\?\s*(.+?)\s*:\s*(.+)",
                               expr, re.S)
        if ternary and "??" not in expr:
            branches = [ternary.group(2).strip(),
                        ternary.group(3).strip()]
            non_empty = [branch for branch in branches
                         if string_literal(branch) not in
                         ("", None) or
                         string_literal(branch) is None]
            if len(non_empty) == 1:
                expr = _strip_casts(non_empty[0])
                continue
        break
    return expr


def _last_assignment(body, var, offset):
    prior = [item for item in _assignments(body)
             if item["var"] == var and item["offset"] < offset]
    return prior[-1] if prior else None


def _provided_token(expr, body, offset, _depth=0):
    if _depth > 4:
        return None
    expr = _unwrap_token_expr(expr)
    header = re.fullmatch(
        r"\$_SERVER\s*\[\s*['\"](?:REDIRECT_)?HTTP_"
        r"([A-Z0-9_]+)['\"]\s*\]", expr)
    if header:
        return {"type": "header",
                "label": "header:" + header.group(1).lower()
                .replace("_", "-")}
    get_header = re.fullmatch(
        r"\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*->get_header\s*\(\s*"
        r"['\"]([^'\"]+)['\"]\s*\)", expr)
    if get_header:
        return {"type": "header",
                "label": "header:" + get_header.group(1).lower()}
    headers_fn = re.fullmatch(
        r"(?:getallheaders|apache_request_headers)\s*\(\s*\)"
        r"\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", expr)
    if headers_fn:
        return {"type": "header",
                "label": "header:" + headers_fn.group(1).lower()}
    request = re.fullmatch(
        r"\$_(POST|GET|REQUEST|COOKIE)\s*\[\s*['\"]([^'\"]+)"
        r"['\"]\s*\]", expr)
    if request:
        return {"type": "request",
                "label": request.group(1).lower() + ":" +
                request.group(2)}
    param = re.fullmatch(
        r"\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*->"
        r"(?:get_param|get_query_params|get_body_params)\s*\(\s*"
        r"['\"]([^'\"]+)['\"]\s*\)", expr)
    if param:
        return {"type": "request",
                "label": "rest_param:" + param.group(1)}
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var:
        assign = _last_assignment(body, var.group(1), offset)
        if assign:
            return _provided_token(assign["expr"], body,
                                   assign["offset"], _depth + 1)
        return None
    indexed = re.fullmatch(
        r"\$([A-Za-z_]\w*)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]",
        expr)
    if indexed:
        assign = _last_assignment(body, indexed.group(1), offset)
        if assign and re.search(
                r"getallheaders|apache_request_headers",
                assign["expr"]):
            return {"type": "header",
                    "label": "header:" +
                    indexed.group(2).lower()}
        if assign and re.search(
                r"get_json_params|get_params|php://input|"
                r"json_decode", assign["expr"]):
            return {"type": "request",
                    "label": "body:" + indexed.group(2)}
    return None


def _secret_token(expr, body, offset, symbols=None,
                  functions=None, hierarchy=None,
                  class_hint=None, _depth=0):
    if _depth > 4:
        return None
    expr = _unwrap_token_expr(expr)
    if string_literal(expr) is not None:
        return None
    call = _parse_call_expr(expr)
    if call and call[0] in ("get_option", "get_site_option",
                            "get_transient") and call[1]:
        option = string_literal(call[1][0])
        if option and _CREDENTIAL_RE.search(option):
            default = call[1][1] if len(call[1]) > 1 else None
            return {"source": call[0], "label": option,
                    "default_public": bool(
                        default and
                        string_literal(default) is not None)}
        return None
    indexed = re.fullmatch(
        r"(.+)\[\s*['\"]([^'\"]+)['\"]\s*\]", expr, re.S)
    if indexed and _CREDENTIAL_RE.search(indexed.group(2)):
        base = _unwrap_token_expr(indexed.group(1))
        base_call = _parse_call_expr(base)
        if base_call and base_call[0] in (
                "get_option", "get_site_option"):
            return {"source": base_call[0],
                    "label": (string_literal(base_call[1][0])
                              or "option") + "[" +
                    indexed.group(2) + "]",
                    "default_public": False}
        var = re.fullmatch(r"\$([A-Za-z_]\w*)", base)
        if var:
            assign = _last_assignment(body, var.group(1), offset)
            if assign and "get_option" in assign["expr"]:
                return {"source": "get_option",
                        "label": indexed.group(2),
                        "default_public": False}
    env = re.fullmatch(
        r"(?:getenv\s*\(\s*['\"]([^'\"]+)['\"]\s*\)|"
        r"\$_(?:ENV|SERVER)\s*\[\s*['\"](?!HTTP_)([^'\"]+)"
        r"['\"]\s*\])", expr)
    if env:
        name = env.group(1) or env.group(2)
        if _CREDENTIAL_RE.search(name):
            return {"source": "environment", "label": name,
                    "default_public": False}
    const = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::)?([A-Z][A-Z0-9_]*)",
        expr)
    if const and _CREDENTIAL_RE.search(const.group(2)):
        cls = (const.group(1) or "").split("\\")[-1]
        if cls in ("self", "static", "parent"):
            cls = class_hint or ""
        if symbols:
            by_class = symbols.get("constants_by_class") or {}
            if (cls and (cls, const.group(2)) in by_class) or \
                    const.group(2) in symbols["constants"]:
                return None
        return {"source": "external_constant",
                "label": const.group(2),
                "default_public": False}
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var:
        assign = _last_assignment(body, var.group(1), offset)
        if assign:
            return _secret_token(
                assign["expr"], body, assign["offset"], symbols,
                functions, hierarchy, class_hint, _depth + 1)
        return None
    prop = re.fullmatch(r"\$this->([A-Za-z_]\w*)", expr)
    if prop and _CREDENTIAL_RE.search(prop.group(1)) and \
            functions:
        found = []
        for lst in functions.values():
            for fn in lst:
                for match in re.finditer(
                        r"\$this->" + prop.group(1) +
                        r"\s*=(?![=>])\s*([^;]+);", fn["body"]):
                    secret = _secret_token(
                        match.group(1), fn["body"],
                        match.start(), symbols, functions,
                        hierarchy, fn.get("class"), _depth + 1)
                    if secret:
                        found.append(secret)
        if found and len({item["label"] for item in found}) == 1:
            return found[0]
        return None
    hash_call = re.search(
        r"\b(sha1|md5|hash|hash_hmac|hash_pbkdf2|wp_hash)\s*\(",
        expr)
    if hash_call or "." in expr:
        for var_match in re.finditer(r"\$([A-Za-z_]\w*)", expr):
            secret = _secret_token(
                "$" + var_match.group(1), body, offset, symbols,
                functions, hierarchy, class_hint, _depth + 1)
            if secret:
                return {
                    "source": "derived_" + secret["source"],
                    "label": secret["label"] + ":derived",
                    "default_public": False,
                    "nonempty": bool(hash_call)}
        for opt_match in re.finditer(
                r"\b(get_option|get_site_option)\s*\(", expr):
            span = _call_span(expr, opt_match.start())
            if not span:
                continue
            secret = _secret_token(
                expr[opt_match.start():span[2]], body, offset,
                symbols, functions, hierarchy, class_hint,
                _depth + 1)
            if secret:
                return {
                    "source": "derived_" + secret["source"],
                    "label": secret["label"] + ":derived",
                    "default_public": False,
                    "nonempty": bool(hash_call)}
    helper = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::|\$this->)?"
        r"([A-Za-z_]\w*)\s*\(.*\)", expr, re.S)
    if helper and functions and \
            _CREDENTIAL_RE.search(helper.group(2)):
        cls = (helper.group(1) or "").split("\\")[-1]
        if cls in ("self", "static", "parent") or \
                expr.startswith("$this->"):
            cls = class_hint or ""
        options = list(functions.get(helper.group(2)) or [])
        if cls:
            allowed = {cls} | set(
                _class_ancestors(hierarchy, cls))
            options = [fn for fn in options
                       if fn.get("class") in allowed]
        if len(options) == 1:
            secrets = []
            for ret_offset, ret_expr in _return_exprs(
                    options[0]["body"]):
                if not ret_expr:
                    return None
                secret = _secret_token(
                    ret_expr, options[0]["body"],
                    ret_offset, symbols, functions,
                    hierarchy, options[0].get("class"),
                    _depth + 1)
                if not secret:
                    return None
                secrets.append(secret)
            if secrets:
                return secrets[0]
    return None


def _nonempty_when_true(component, candidates):
    component = _strip_casts(component)
    for candidate in candidates:
        escaped = re.escape(candidate)
        patterns = [
            r"!\s*empty\s*\(\s*" + escaped + r"\s*\)",
            escaped + r"\s*!==?\s*(?:''|\"\")",
            r"(?:''|\"\")\s*!==?\s*" + escaped,
            r"strlen\s*\(\s*" + escaped +
            r"\s*\)\s*(?:>|>=)\s*[01]",
        ]
        if any(re.fullmatch(pattern, component)
               for pattern in patterns):
            return True
        if component == candidate:
            return True
    return False


def _nonempty_when_false(component, candidates):
    component = _strip_casts(component)
    for candidate in candidates:
        escaped = re.escape(candidate)
        patterns = [
            r"empty\s*\(\s*" + escaped + r"\s*\)",
            escaped + r"\s*===?\s*(?:''|\"\"|false|null)",
            r"(?:''|\"\"|false|null)\s*===?\s*" + escaped,
            r"!\s*" + escaped,
            r"strlen\s*\(\s*" + escaped + r"\s*\)\s*===?\s*0",
        ]
        if any(re.fullmatch(pattern, component)
               for pattern in patterns):
            return True
    return False


def _expr_nonempty_proof(expr, predicate, body, offset,
                         component_negated):
    """Nonempty proof on the path where the token comparison
    holds: positive component in an AND predicate (predicate
    true), negated component in an OR predicate (predicate
    false), or a prior terminating empty check."""
    candidates = {_unwrap_token_expr(expr)}
    var = re.fullmatch(r"\$([A-Za-z_]\w*)",
                       _unwrap_token_expr(expr))
    if var:
        candidates.add("$" + var.group(1))
    predicate = predicate or ""
    ors = _reg_split_bool(predicate, "||")
    ands = _reg_split_bool(predicate, "&&")
    if component_negated and ors:
        if any(_nonempty_when_false(part, candidates)
               for part in ors):
            return True
    if not component_negated and ands:
        if any(_nonempty_when_true(part, candidates)
               for part in ands):
            return True
    if not ors and not ands:
        return False
    prior = body[:offset]
    for candidate in candidates:
        escaped = re.escape(candidate)
        if re.search(
                r"if\s*\(\s*(?:empty\s*\(\s*" + escaped +
                r"\s*\)|!\s*" + escaped + r")\s*\)\s*"
                r"(?:\{[^}]*\b(?:return|wp_send_json_error|"
                r"wp_send_json|wp_die|die|exit|throw)\b|"
                r"\b(?:return|wp_send_json_error|wp_send_json|"
                r"wp_die|die|exit|throw)\b)",
                prior, re.S):
            return True
        if re.search(
                r"if\s*\(\s*!\s*empty\s*\(\s*" + escaped +
                r"\s*\)\s*\)\s*\{[^}]*\breturn\b",
                prior, re.S):
            pass
    return False


def _secret_nonempty_proof(secret_expr, secret, predicate,
                           body, offset, component_negated=False):
    if secret.get("nonempty"):
        return True
    if secret["source"] in ("external_constant", "environment"):
        return True
    if secret.get("default_public"):
        return False
    return _expr_nonempty_proof(
        secret_expr, predicate, body, offset, component_negated)


def _token_guard_from_component(component, predicate, body,
                                offset, symbols, functions,
                                hierarchy, class_hint):
    component = _strip_casts(component)
    negated = False
    inner = component
    if inner.startswith("!") and not inner.startswith("!="):
        negated = True
        inner = _strip_casts(inner[1:])
    comparison = None
    provided = secret = None
    secret_expr = None
    atom_expr = None
    hash_call = None
    match = re.search(r"\bhash_equals\s*\(", inner)
    if match:
        span = _call_span(inner, match.start())
        if span and len(span[1]) >= 2 and \
                _norm_expr(inner) in (
                    _norm_expr(inner[match.start():span[2]]),
                    _norm_expr(inner[match.start():span[2]]) +
                    "===true",
                    _norm_expr(inner[match.start():span[2]]) +
                    "==true"):
            hash_call = span
            comparison = "hash_equals"
            atom_expr = inner[match.start():span[2]]
            left, right = span[1][0], span[1][1]
            provided = _provided_token(left, body, offset)
            secret = _secret_token(right, body, offset, symbols,
                                   functions, hierarchy,
                                   class_hint)
            secret_expr = right
            if not provided or not secret:
                provided = _provided_token(right, body, offset)
                secret = _secret_token(left, body, offset,
                                       symbols, functions,
                                       hierarchy, class_hint)
                secret_expr = left
    if comparison is None:
        comp = None
        depth, quote = 0, None
        i = 0
        while i < len(inner):
            ch = inner[i]
            if quote:
                if ch == quote and inner[i - 1] != "\\":
                    quote = None
            elif ch in "'\"":
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0:
                for op in ("===", "!==", "==", "!="):
                    if inner.startswith(op, i):
                        comp = (inner[:i].strip(), op,
                                inner[i + len(op):].strip())
                        break
                if comp:
                    break
            i += 1
        if not comp:
            return None
        left, op, right = comp
        if op in ("!==", "!="):
            negated = not negated
            positive_op = "===" if op == "!==" else "=="
        else:
            positive_op = op
        comparison = "strict" if positive_op == "===" else "loose"
        atom_expr = left + " " + positive_op + " " + right
        provided = _provided_token(left, body, offset)
        secret = _secret_token(right, body, offset, symbols,
                               functions, hierarchy, class_hint)
        secret_expr = right
        if not provided or not secret:
            provided = _provided_token(right, body, offset)
            secret = _secret_token(left, body, offset, symbols,
                                   functions, hierarchy,
                                   class_hint)
            secret_expr = left
    if not provided or not secret:
        return None
    if comparison == "loose" and provided["type"] != "header":
        comparison = "loose_untyped"
    nonempty = _secret_nonempty_proof(
        secret_expr, secret, predicate, body, offset, negated)
    provided_expr = left if _provided_token(
        left, body, offset) else right
    provided_nonempty = _expr_nonempty_proof(
        provided_expr, predicate, body, offset, negated)
    if comparison == "strict":
        # Strict typing blocks false/null/array juggling; a
        # public or empty literal default is the failure mode.
        fails_closed = not secret.get("default_public")
    elif comparison in ("hash_equals", "loose"):
        fails_closed = bool(
            (nonempty or provided_nonempty)
            and not secret.get("default_public"))
    else:
        fails_closed = False
    atom = {"kind": "token", "expr": atom_expr, "polarity": True}
    return {
        "kind": "token", "detail": provided["label"],
        "dominates": False,
        "comparison": "loose_header" if comparison == "loose"
        else comparison,
        "provided": provided["label"],
        "secret_source": secret["source"],
        "secret_label": secret["label"],
        "empty_secret_checked": nonempty,
        "fails_closed": fails_closed,
        "_atom": atom,
    }


def _token_guards_from_predicate(predicate, body, offset,
                                 symbols, functions, hierarchy,
                                 class_hint):
    guards = []
    components = [predicate]
    for op in ("||", "&&"):
        split = []
        for part in components:
            pieces = _reg_split_bool(part, op)
            split.extend(pieces if pieces else [part])
        components = split
    for component in components:
        guard = _token_guard_from_component(
            component, predicate, body, offset, symbols,
            functions, hierarchy, class_hint)
        if guard:
            guards.append(guard)
    return guards


def _predicate_exprs(body, upto=None):
    limit = len(body) if upto is None else upto
    predicates = []
    for cond, start, stop, block in _if_blocks(body, limit):
        predicates.append((cond, start))
    for ret_offset, ret_expr in _return_exprs(body[:limit]):
        predicates.append((ret_expr, ret_offset))
    for item in _assignments(body):
        if item["offset"] < limit:
            predicates.append((item["expr"], item["offset"]))
    return predicates


def _token_guards_before(body, offset, symbols=None,
                         functions=None, hierarchy=None,
                         class_hint=None):
    guards = []
    for predicate, pred_offset in _predicate_exprs(body, offset):
        for guard in _token_guards_from_predicate(
                predicate, body, pred_offset, symbols, functions,
                hierarchy, class_hint):
            variants = _atom_variants(body, guard["_atom"],
                                      upto=offset)
            dominates = any(
                _guard_dominates(body, offset, [variant])
                for variant in variants)
            if not dominates:
                # Standalone short-circuit statement.
                for match in re.finditer(
                        r"\bhash_equals\s*\(", body[:offset]):
                    span = _call_span(body, match.start())
                    if span and _norm_expr(
                            body[match.start():span[2]]) == \
                            _norm_expr(guard["_atom"]["expr"]):
                        dominates = _die_short_circuit(
                            body, match.start(), span[2])
            guard = dict(guard)
            guard["dominates"] = dominates
            guard.pop("_atom", None)
            guards.append(guard)
    return _dedupe_guards(guards)


def _token_guards_in_body(body, via, symbols=None,
                          functions=None, hierarchy=None,
                          class_hint=None, bindings=None,
                          context=None):
    guards = []
    for predicate, pred_offset in _predicate_exprs(body):
        for guard in _token_guards_from_predicate(
                predicate, body, pred_offset, symbols, functions,
                hierarchy, class_hint):
            variants = _atom_variants(body, guard["_atom"])
            dominates = any(
                _body_guard_guarantee(body, variant, bindings,
                                  context)
                for variant in variants)
            guard = dict(guard)
            guard["dominates"] = dominates
            guard["via"] = via
            guard.pop("_atom", None)
            guards.append(guard)
    return _dedupe_guards(guards)


# ----------------------------------------------------------------
# Nonce minting exposure
# ----------------------------------------------------------------

def _registration_index(texts, functions, hierarchy=None,
                        property_classes=None):
    """Function id -> registrations that can invoke it, plus
    closure registration spans for inline minting."""
    by_function = {}
    closures = []

    def record(ref, registration, path, offset):
        enclosing = _reg_enclosing(functions, path, offset)
        ref = _normalize_callback_ref(
            ref, enclosing.get("class") if enclosing else None,
            hierarchy, property_classes)
        registration = dict(registration)
        registration["file"] = path
        registration["offset"] = offset
        registration["registering_function"] = enclosing
        if ref.get("closure_body") is not None:
            registration["closure_body"] = ref["closure_body"]
            closures.append(registration)
            return
        name = ref.get("name")
        if not name:
            return
        for fn in functions.get(name) or []:
            hint = ref.get("class_hint")
            if hint:
                allowed = {hint} | set(
                    _class_ancestors(hierarchy, hint))
                if fn.get("class") not in allowed:
                    continue
            elif fn.get("class") is not None:
                continue
            by_function.setdefault(id(fn), []).append(
                registration)

    for path, text in texts.items():
        for match in re.finditer(
                r"\b(add_action|add_filter|add_shortcode)\s*\(",
                text):
            paren = match.end() - 1
            end = match_delim(text, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(text[paren + 1:end - 1])
            if len(args) < 2:
                continue
            hook = string_literal(args[0])
            record(parse_callback(args[1]), {
                "kind": "shortcode" if match.group(1) ==
                "add_shortcode" else "hook",
                "hook": hook,
            }, path, match.start())
        for fn_name, cap_index in _MENU_CAP_INDEX.items():
            for match in re.finditer(
                    r"\b" + fn_name + r"\s*\(", text):
                paren = match.end() - 1
                end = match_delim(text, paren, "(", ")")
                if end == -1:
                    continue
                args = split_args(text[paren + 1:end - 1])
                callback_index = _MENU_CALLBACK_INDEX[fn_name]
                if len(args) <= callback_index:
                    continue
                record(parse_callback(args[callback_index]), {
                    "kind": "menu",
                    "hook": fn_name,
                    "cap": string_literal(args[cap_index])
                    if len(args) > cap_index else None,
                    "cap_expr": args[cap_index]
                    if len(args) > cap_index else None,
                }, path, match.start())
    return {"by_function": by_function, "closures": closures}


def _site_above_low_caps(path, offset, texts, functions,
                         symbols, registry, hierarchy):
    text = texts[path]
    enclosing = _reg_enclosing(functions, path, offset)
    if enclosing:
        body_offset = offset - enclosing["body_offset"]
        guards = guards_before(
            enclosing["body"], body_offset, symbols, functions,
            enclosing.get("class"), registry, hierarchy)
        caps = [guard["detail"] for guard in guards
                if guard["kind"] == "capability" and
                guard["dominates"] and
                guard["detail"] not in _LOW_CAPS_157 and
                not guard["detail"].startswith("dynamic:")]
        if caps:
            return caps
        gates = _reg_gates_at_site(
            enclosing["body"], body_offset, path,
            enclosing["body_offset"], text, texts, symbols,
            functions, enclosing.get("class"))
        return [guard["detail"] for guard in gates
                if guard["detail"] not in _LOW_CAPS_157]
    guards = _reg_gates_at_site(
        text, offset, path, 0, text, texts, symbols, functions,
        None)
    return [guard["detail"] for guard in guards
            if guard["detail"] not in _LOW_CAPS_157]


def _classify_registration(registration, texts, functions,
                           symbols, registry, hierarchy):
    if registration["kind"] == "menu":
        cap = registration.get("cap")
        if not cap and registration.get("cap_expr"):
            registering = registration.get("registering_function")
            resolved = _capability_detail(
                registration["cap_expr"], symbols, functions,
                registering.get("class") if registering else None)
            if resolved and not resolved.startswith("dynamic:"):
                cap = resolved
            else:
                # A menu page gated by an unresolved capability
                # expression is not proven exposed.
                return "unknown", []
        if cap and cap not in _LOW_CAPS_157:
            return "admin_only", [cap]
        return "exposed", []
    if registration["kind"] == "shortcode":
        return "exposed", []
    caps = _site_above_low_caps(
        registration["file"], registration["offset"], texts,
        functions, symbols, registry, hierarchy)
    if caps:
        return "admin_only", caps
    hook = registration.get("hook") or ""
    if hook in _FRONTEND_HOOKS or \
            hook.startswith("wp_ajax_") or \
            hook.startswith("admin_post_") or \
            hook.startswith("admin_") or \
            hook in ("admin_menu", "admin_init",
                     "admin_enqueue_scripts"):
        # Admin hooks still fire for subscribers (profile.php);
        # without a cap gate the nonce is obtainable.
        return "exposed", []
    return "unknown", []


def _classify_mint_function(fn, texts, functions, symbols,
                            registry, hierarchy, index,
                            depth=0, seen=None):
    seen = seen or set()
    if id(fn) in seen or depth > 2:
        return "unknown", []
    registrations = index["by_function"].get(id(fn)) or []
    if registrations:
        results = [_classify_registration(
            registration, texts, functions, symbols, registry,
            hierarchy) for registration in registrations]
        if all(result[0] == "admin_only" for result in results):
            caps = sorted({cap for _, found in results
                           for cap in found})
            return "admin_only", caps
        if any(result[0] == "exposed" for result in results):
            return "exposed", []
        return "unknown", []
    sites = _reg_call_sites(fn, functions, texts)
    if not sites:
        return "unknown", []
    results = []
    for site in sites:
        caps = _site_above_low_caps(
            site["file"], site["offset"], texts, functions,
            symbols, registry, hierarchy)
        if caps:
            results.append(("admin_only", caps))
            continue
        caller = site.get("enclosing")
        if caller:
            results.append(_classify_mint_function(
                caller, texts, functions, symbols, registry,
                hierarchy, index, depth + 1,
                seen | {id(fn)}))
        else:
            results.append(("unknown", []))
    if results and all(result[0] == "admin_only"
                       for result in results):
        caps = sorted({cap for _, found in results
                       for cap in found})
        return "admin_only", caps
    if any(result[0] == "exposed" for result in results):
        return "exposed", []
    return "unknown", []


def _combine_mint_results(results):
    if results and all(r[0] == "admin_only" for r in results):
        return "admin_only", sorted(
            {cap for _, caps in results for cap in caps})
    if any(r[0] == "exposed" for r in results):
        return "exposed", []
    return "unknown", []


def _classify_closure_hook_site(path, offset, texts, functions,
                                symbols, registry, hierarchy,
                                index):
    """Factory/mint site inside an add_action closure: classify
    by the custom hook's firing sites. Core hooks that fire for
    low actors are exposed; a custom hook with no firing site
    in the plugin stays unknown."""
    text = texts[path]
    for match in re.finditer(r"\b(add_action|add_filter)\s*\(",
                             text):
        paren = match.end() - 1
        end = match_delim(text, paren, "(", ")")
        if end == -1 or not (match.start() <= offset < end):
            continue
        args = split_args(text[paren + 1:end - 1])
        hook = string_literal(args[0]) if args else None
        if not hook:
            return "unknown", []
        if hook in _FRONTEND_HOOKS or \
                hook.startswith(("wp_ajax_", "admin_post_",
                                 "admin_")) or \
                hook in ("admin_menu", "admin_init",
                         "admin_enqueue_scripts"):
            return "exposed", []
        results = []
        for other_path, other_text in texts.items():
            for fire in re.finditer(
                    r"\bdo_action\s*\(\s*['\"]" +
                    re.escape(hook) + r"['\"]", other_text):
                closure = _classify_closure_hook_site(
                    other_path, fire.start(), texts, functions,
                    symbols, registry, hierarchy, index)
                if closure[0] != "unknown":
                    results.append(closure)
                    continue
                caps = _site_above_low_caps(
                    other_path, fire.start(), texts, functions,
                    symbols, registry, hierarchy)
                if caps:
                    results.append(("admin_only", caps))
                    continue
                caller = _reg_enclosing(
                    functions, other_path, fire.start())
                if caller:
                    results.append(_classify_mint_function(
                        caller, texts, functions, symbols,
                        registry, hierarchy, index))
                else:
                    results.append(_classify_closure_hook_site(
                        other_path, fire.start(), texts,
                        functions, symbols, registry, hierarchy,
                        index))
        return _combine_mint_results(results)
    return "unknown", []


def _classify_factory_sites(cls, texts, functions, symbols,
                            registry, hierarchy, index):
    """Call sites that instantiate cls, directly or through a
    createInstance factory, classified by their enclosing
    function. Empty when no site is found."""
    results = []
    patterns = [
        r"\b\\?" + re.escape(cls) +
        r"\s*::\s*createInstance\s*\(",
        r"\bnew\s+\\?" + re.escape(cls) + r"\s*\(",
    ]
    for path, text in texts.items():
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                caps = _site_above_low_caps(
                    path, match.start(), texts, functions,
                    symbols, registry, hierarchy)
                if caps:
                    results.append(("admin_only", caps))
                    continue
                caller = _reg_enclosing(
                    functions, path, match.start())
                if caller:
                    results.append(_classify_mint_function(
                        caller, texts, functions, symbols,
                        registry, hierarchy, index))
                else:
                    results.append(_classify_closure_hook_site(
                        path, match.start(), texts, functions,
                        symbols, registry, hierarchy, index))
    return results


def _classify_template_mint(path, texts, functions, symbols,
                            registry, hierarchy, index):
    """File-scope mint in a template: classify by the functions
    that reference the template by name, e.g.
    loadPHPFile(getTemplate('installer-page.html.php')) in a
    page constructor reached through a factory from a menu
    callback."""
    basename = path.rsplit("/", 1)[-1]
    if "." not in basename:
        return "unknown", []
    results = []
    for other_path, text in texts.items():
        if other_path == path or basename not in text:
            continue
        for match in re.finditer(
                r"['\"][^'\"]*" + re.escape(basename) +
                r"['\"]", text):
            fn = _reg_enclosing(functions, other_path,
                                match.start())
            if not fn:
                continue
            caps = _site_above_low_caps(
                other_path, match.start(), texts, functions,
                symbols, registry, hierarchy)
            if caps:
                results.append(("admin_only", caps))
                continue
            if fn["name"] == "__construct" and fn.get("class"):
                factory = _classify_factory_sites(
                    fn["class"], texts, functions, symbols,
                    registry, hierarchy, index)
                if factory:
                    results.extend(factory)
                    continue
            results.append(_classify_mint_function(
                fn, texts, functions, symbols, registry,
                hierarchy, index))
    return _combine_mint_results(results)


def _call_args_at(text, offset, name):
    match = re.search(re.escape(name) + r"\s*\(",
                      text[offset:offset + 300])
    if not match:
        return None
    paren = offset + match.end() - 1
    end = match_delim(text, paren, "(", ")")
    if end == -1:
        return None
    return split_args(text[paren + 1:end - 1])


def _param_literal_domain(fn, param_index, texts, functions,
                          depth=0, seen=None):
    """Literal values a parameter can take across every found
    call site, following variable passthrough one caller up.
    None when any call site is unresolved: exclusion requires
    a complete domain."""
    if depth > 2:
        return None
    seen = seen or set()
    if id(fn) in seen:
        return None
    sites = _reg_call_sites(fn, functions, texts)
    if not sites:
        return None
    values = set()
    for site in sites:
        args = _call_args_at(texts[site["file"]],
                             site["offset"], fn["name"])
        if not args or len(args) <= param_index:
            return None
        arg = args[param_index].strip()
        literal = string_literal(arg)
        if literal is not None:
            values.add(literal)
            continue
        var = re.fullmatch(r"\$([A-Za-z_]\w*)", arg)
        caller = site.get("enclosing")
        if var and caller and var.group(1) in (
                caller.get("params") or []):
            sub = _param_literal_domain(
                caller,
                caller["params"].index(var.group(1)),
                texts, functions, depth + 1, seen | {id(fn)})
            if sub is None:
                return None
            values |= sub
            continue
        return None
    return values or None


def _mint_domain_excludes(action, mint_expr, enclosing,
                          texts, functions):
    """Dynamic mint 'prefix' . $param where $param's complete
    literal domain cannot produce this action, e.g.
    wp_create_nonce('wpgmza_' . $route) with $route ranging
    over registered route literals only."""
    if not enclosing:
        return False
    parts = _split_top((mint_expr or "").strip(), ".")
    if len(parts) != 2:
        return False
    prefix = string_literal(parts[0].strip())
    suffix = string_literal(parts[1].strip())
    if prefix is not None:
        var = re.fullmatch(r"\$([A-Za-z_]\w*)",
                           parts[1].strip())
        make = lambda value: prefix + value
    elif suffix is not None:
        var = re.fullmatch(r"\$([A-Za-z_]\w*)",
                           parts[0].strip())
        make = lambda value: value + suffix
    else:
        return False
    if not var or var.group(1) not in (
            enclosing.get("params") or []):
        return False
    domain = _param_literal_domain(
        enclosing,
        enclosing["params"].index(var.group(1)),
        texts, functions)
    if domain is None:
        return False
    if action.endswith("*"):
        return all(not make(value).startswith(action[:-1])
                   for value in domain)
    return all(make(value) != action for value in domain)


CORE_NONCE_ACTIONS = {
    "wp_rest", "log-out", "verify-theme-editor-email",
    "update-core", "upgrade-core", "delete-user",
    "remove-user", "promote-user", "delete-site",
    "archive-site", "unarchive-site", "spam-site",
    "unspam-site", "deactivate-site", "activate-site",
    "setup-network", "upgrade-network",
}
CORE_NONCE_PREFIXES = (
    "bulk-", "activate-plugin_", "deactivate-plugin_",
    "upgrade-plugin_", "delete-plugin_", "install-plugin_",
    "activate-theme_", "switch-theme_", "delete-theme_",
    "install-theme_", "edit-theme_", "edit-plugin_",
    "trash-post_", "untrash-post_", "delete-post_",
    "delete-page_", "delete-comment_", "approve-comment_",
    "spam-comment_", "unspam-comment_", "trash-comment_",
    "untrash-comment_",
)


def _is_core_nonce_action(action):
    return action in CORE_NONCE_ACTIONS or \
        action.startswith(CORE_NONCE_PREFIXES)


_NONCE_MINT_PATTERNS = [
    (r"\bwp_create_nonce\s*\(", 0, ""),
    (r"\bwp_nonce_field\s*\(", 0, ""),
    (r"\bwp_nonce_url\s*\(", 1, ""),
    # settings_fields($group) mints "{$group}-options".
    (r"\bsettings_fields\s*\(", 0, "-options"),
]
_MINT_SITE_CACHE: dict[int, tuple[dict, list]] = {}


def _mint_sites_by_file(texts):
    key = id(texts)
    holder = _MINT_SITE_CACHE.get(key)
    if holder is not None and holder[0] is texts:
        return holder[1]
    if len(_MINT_SITE_CACHE) >= 4:
        _MINT_SITE_CACHE.clear()
    out = []
    for path, text in texts.items():
        for pattern, arg_index, mint_suffix in _NONCE_MINT_PATTERNS:
            for match in re.finditer(pattern, text):
                paren = match.end() - 1
                end = match_delim(text, paren, "(", ")")
                if end == -1:
                    continue
                args = split_args(text[paren + 1:end - 1])
                if len(args) <= arg_index:
                    continue
                out.append((path, match.start(), args[arg_index],
                            mint_suffix))
    _MINT_SITE_CACHE[key] = (texts, out)
    return out


def _nonce_exposure(action, texts, functions, symbols,
                    registry, hierarchy, index):
    prefix = action[:-1] if action.endswith("*") else None
    if prefix is None and _is_core_nonce_action(action):
        # Core mints this action outside the plugin; a plugin
        # mint site behind admin caps does not make it
        # admin-only, and no plugin mint does not make it
        # unminted.
        return {"exposure": "unknown", "mint_caps": [],
                "mint_sites": []}
    if action == "-1":
        return {"exposure": "unknown", "mint_caps": [],
                "mint_sites": []}
    sites = []
    for path, offset, arg, mint_suffix in _mint_sites_by_file(texts):
        text = texts[path]
        minted = _tag_pattern(arg, symbols)
        if mint_suffix:
            minted = {
                "literal": minted["literal"] + mint_suffix
                if minted["literal"] else None,
                "prefix": minted["prefix"],
                "suffix": minted["suffix"] + mint_suffix,
                "dynamic": minted["dynamic"],
            }
        if prefix is not None:
            possible = bool(
                minted["literal"] and
                minted["literal"].startswith(prefix)) or \
                _patterns_can_match(
                    {"literal": None, "prefix": prefix,
                     "suffix": "", "dynamic": True},
                    minted)
        else:
            possible = minted["literal"] == action or \
                (minted["dynamic"] and
                 _patterns_can_match(
                     {"literal": action,
                      "prefix": action,
                      "suffix": action,
                      "dynamic": False}, minted))
        if not possible:
            continue
        enclosing = _reg_enclosing(functions, path, offset)
        if _mint_domain_excludes(
                action, arg, enclosing,
                texts, functions):
            continue
        if action.endswith("*") and \
                minted.get("prefix", "").startswith(
                    action[:-1]) and not _patterns_can_match(
                        {"literal": None,
                         "prefix": action[:-1],
                         "suffix": "", "dynamic": True},
                        minted):
            continue
        classification, caps = "unknown", []
        direct_caps = _site_above_low_caps(
            path, offset, texts, functions,
            symbols, registry, hierarchy)
        if direct_caps:
            classification, caps = "admin_only", direct_caps
        elif enclosing:
            classification, caps = \
                _classify_mint_function(
                    enclosing, texts, functions, symbols,
                    registry, hierarchy, index)
        else:
            classification, caps = \
                _classify_template_mint(
                    path, texts, functions, symbols,
                    registry, hierarchy, index)
            for registration in index["closures"]:
                if classification != "unknown":
                    break
                if registration["file"] == path and \
                        registration["offset"] <= offset:
                    classification, caps = \
                        _classify_registration(
                            registration, texts,
                            functions, symbols, registry,
                            hierarchy)
        sites.append({
            "site": "%s:%d" % (
                path, line_of(text, offset)),
            "function": enclosing["name"]
            if enclosing else None,
            "classification": classification,
            "caps": caps,
        })
    if sites and all(site["classification"] == "admin_only"
                     for site in sites):
        exposure = "admin_only"
    elif any(site["classification"] == "exposed"
             for site in sites):
        exposure = "exposed"
    elif not sites and (action in ("-1", "wp_rest") or
                        action.endswith("*")):
        exposure = "unknown"
    elif not sites and action.startswith("dynamic:"):
        exposure = "unknown"
    elif not sites:
        # Only a fixed, plugin-specific literal action can be
        # proven unminted. Prefix/dynamic actions (x_* from a
        # concatenation with request data), core default "-1",
        # and unresolved dynamic: actions may be minted outside
        # this plugin, so they stay unknown (still weak).
        if prefix is not None or action == "-1" or action.startswith("dynamic:"):
            exposure = "unknown"
        elif any(re.search(r"\$[A-Za-z_]\w*\s*=\s*['\"]" + re.escape(action) + r"['\"]", txt) for txt in texts.values()):
            # Resolved via property/variable indirection (e.g. $this->identifier):
            # mint may use same indirection, so literal scan cannot prove unminted.
            exposure = "unknown"
        else:
            exposure = "unminted"
    else:
        exposure = "unknown"
    caps = sorted({cap for site in sites for cap in site["caps"]})
    return {"exposure": exposure, "mint_caps": caps,
            "mint_sites": sites}



# Phase 15.6.1: registration gates.
#
# An entrypoint registered only when the current actor holds a
# capability is not reachable by lower actors, even when the handler
# itself has no capability check. Gate evidence is emitted as a
# capability guard with via="registration_gate" so frontier verdict
# logic prices the effective actor without a schema change.
#
# A gate is proven only when the condition dominating registration
# implies the capability: a positive if branch containing the
# registration, a negated terminating branch before it, or every
# call site of the registering function being gated (caller chain,
# depth <= 2). One ungated call site kills caller propagation.
# Boolean constants resolve through define()/const provenance:
# every definition must be capability-derived for the current user
# or provably never true (an unauthenticated false fallback), and
# at least one definition must be capability-derived.
# is_admin() and is_user_logged_in() are not actor gates.
_REG_NON_GATE_CONSTS = {
    "ABSPATH", "WPINC", "WP_DEBUG", "WP_CONTENT_DIR",
    "WP_PLUGIN_DIR", "TRUE", "FALSE", "NULL",
}
_REG_TERMINATOR_RE = re.compile(
    r"\b(return|wp_send_json_error|wp_send_json_success|"
    r"wp_send_json|wp_die|die|exit|throw|continue|break)\b")
_REG_ADMIN_CAPS = {
    "manage_options", "install_plugins", "activate_plugins",
    "delete_plugins", "install_themes", "switch_themes",
    "edit_theme_options", "update_core", "update_plugins",
    "update_themes", "promote_users", "remove_users",
    "create_users", "delete_users", "edit_users", "super_admin",
}


def _reg_split_bool(expr, op):
    parts, depth, quote, start, i = [], 0, None, 0, 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            if ch == quote and expr[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and expr.startswith(op, i):
            parts.append(expr[start:i])
            i += len(op)
            start = i
            continue
        i += 1
    parts.append(expr[start:])
    parts = [p.strip() for p in parts if p.strip()]
    return parts if len(parts) > 1 else None


def _reg_user_is_current(arg, context):
    arg = (arg or "").strip()
    if "wp_get_current_user" in arg or \
            "get_current_user_id" in arg:
        return True
    if re.fullmatch(
            r"\$(current_user|currentUser|current_user_id)", arg):
        return True
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", arg)
    if var and context:
        assigns = re.findall(
            r"\$" + var.group(1) + r"\s*=\s*([^;]+);", context)
        if assigns and ("wp_get_current_user" in assigns[-1]
                        or "get_current_user_id" in assigns[-1]):
            return True
    return False


def _reg_direct_caps(expr, context, symbols, functions,
                     class_hint):
    caps = []
    for match in re.finditer(
            r"\b(current_user_can|user_can)\s*\(", expr):
        before = expr[max(0, match.start() - 2):match.start()]
        if before.endswith("->") or before.endswith("::"):
            continue
        paren = match.end() - 1
        end = match_delim(expr, paren, "(", ")")
        if end == -1:
            continue
        args = split_args(expr[paren + 1:end - 1])
        if match.group(1) == "current_user_can":
            if not args:
                continue
            cap_expr = args[0]
        else:
            if len(args) < 2 or not _reg_user_is_current(
                    args[0], context):
                continue
            cap_expr = args[1]
        caps.append(_capability_detail(
            cap_expr, symbols, functions, class_hint))
    if re.search(r"(?<![\w$>:-])is_super_admin\s*\(", expr):
        caps.append("super_admin")
    return caps


_ENCLOSING_INDEX_CACHE: dict[int, tuple[dict, dict]] = {}


def _functions_by_file(functions):
    key = id(functions)
    holder = _ENCLOSING_INDEX_CACHE.get(key)
    if holder is not None and holder[0] is functions:
        return holder[1]
    if len(_ENCLOSING_INDEX_CACHE) >= 4:
        _ENCLOSING_INDEX_CACHE.clear()
    index = {}
    for lst in functions.values():
        for fn in lst:
            index.setdefault(fn.get("file"), []).append(fn)
    _ENCLOSING_INDEX_CACHE[key] = (functions, index)
    return index


def _reg_enclosing(functions, file, offset):
    best = None
    for fn in _functions_by_file(functions).get(file, ()):
        start = fn["body_offset"]
        if start <= offset < start + len(fn["body"]):
            if best is None or \
                    len(fn["body"]) < len(best["body"]):
                best = fn
    return best


def _reg_expr_never_true(expr):
    expr = _strip_outer_parens((expr or "").strip())
    if not expr:
        return False
    lowered = re.sub(r"\s+", "", expr.lower())
    if lowered in ("false", "0", "null", "''", '""',
                   "!true", "!(true)"):
        return True
    ors = _reg_split_bool(expr, "||")
    if ors:
        return all(_reg_expr_never_true(part) for part in ors)
    ands = _reg_split_bool(expr, "&&")
    if ands:
        return any(_reg_expr_never_true(part) for part in ands)
    return False

def _reg_constant_caps(name, texts, symbols, functions, depth=0):
    if depth > 2 or name in _REG_NON_GATE_CONSTS:
        return []
    definitions = []
    for path, text in texts.items():
        if name not in text:
            continue
        for match in re.finditer(r"\bdefine\s*\(", text):
            paren = match.end() - 1
            end = match_delim(text, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(text[paren + 1:end - 1])
            if len(args) >= 2 and \
                    string_literal(args[0]) == name:
                fn = _reg_enclosing(functions, path,
                                    match.start())
                context = fn["body"] if fn else \
                    text[:match.start()]
                definitions.append((args[1], context))
        for match in re.finditer(
                r"\bconst\s+" + re.escape(name) +
                r"\s*=\s*([^;]+);", text):
            definitions.append(
                (match.group(1), text[:match.start()]))
    if not definitions:
        return []
    cap_sets = []
    for expr, context in definitions:
        if _reg_expr_never_true(expr):
            # A definition that can never be true (the
            # unauthenticated false fallback) does not weaken
            # the implication: constant true still requires
            # a capability-derived definition to have run.
            continue
        caps = _reg_expr_implied_caps(
            expr, context, texts, symbols, functions, None,
            depth + 1)
        if not caps:
            # A definition that may be true for reasons
            # unrelated to the current actor poisons
            # provenance.
            return []
        cap_sets.append(set(caps))
    if not cap_sets:
        return []
    return sorted(set.intersection(*cap_sets))


def _reg_expr_implied_caps(expr, context, texts, symbols,
                           functions, class_hint, depth=0):
    # Capabilities guaranteed when expr evaluates true.
    expr = _strip_outer_parens((expr or "").strip())
    if not expr:
        return []
    ors = _reg_split_bool(expr, "||")
    if ors:
        sets = [set(_reg_expr_implied_caps(
            part, context, texts, symbols, functions,
            class_hint, depth)) for part in ors]
        return sorted(set.intersection(*sets)) if sets else []
    ands = _reg_split_bool(expr, "&&")
    if ands:
        out = []
        for part in ands:
            out.extend(_reg_expr_implied_caps(
                part, context, texts, symbols, functions,
                class_hint, depth))
        return sorted(set(out))
    comp = re.fullmatch(
        r"(.+?)\s*(===|==|!==|!=)\s*(true|false)",
        expr, re.S | re.I)
    if not comp:
        rev = re.fullmatch(
            r"(true|false)\s*(===|==|!==|!=)\s*(.+)",
            expr, re.S | re.I)
        if rev:
            comp = (rev.group(3), rev.group(2), rev.group(1))
    if comp:
        inner, op, val = comp[0], comp[1], comp[2].lower()
        if (op in ("===", "==") and val == "true") or \
                (op in ("!==", "!=") and val == "false"):
            return _reg_expr_implied_caps(
                inner, context, texts, symbols, functions,
                class_hint, depth)
        return []
    if expr.startswith("!"):
        inner = _strip_outer_parens(expr[1:].strip())
        if inner.startswith("!"):
            return _reg_expr_implied_caps(
                inner[1:], context, texts, symbols, functions,
                class_hint, depth)
        return []
    if "?" in expr:
        # Only cap-check ? true : false implies the capability.
        if re.fullmatch(
                r"\(?\s*(?:current_user_can|user_can|"
                r"is_super_admin)\b.*\?\s*true\s*:\s*false"
                r"\s*\)?", expr, re.S):
            return _reg_direct_caps(
                expr, context, symbols, functions, class_hint)
        return []
    filt = _parse_call_expr(expr)
    if filt and filt[0] == "apply_filters" and \
            len(filt[1]) >= 2:
        registry = _filter_registry_for_texts(texts, functions)
        if _filter_override_true(
                registry, filt[1][0], functions, symbols,
                _class_hierarchy(texts)):
            return []
        return _reg_expr_implied_caps(
            filt[1][1], context, texts, symbols, functions,
            class_hint, depth)
    if filt and filt[0] not in (
            "current_user_can", "user_can", "is_super_admin"):
        # some_fn(current_user_can(...)) does not imply the
        # capability; predicate helpers are handled below
        # only for bare no-argument calls.
        if filt[1]:
            return []
    caps = _reg_direct_caps(
        expr, context, symbols, functions, class_hint)
    if caps:
        return sorted(set(caps))
    # A variable assigned a capability-derived boolean.
    var = re.fullmatch(r"\$([A-Za-z_]\w*)", expr)
    if var and context and depth <= 2:
        assigns = list(re.finditer(
            r"\$" + var.group(1) + r"\s*=(?![=>])\s*([^;]+);",
            context))
        if assigns:
            last = assigns[-1]
            return _reg_expr_implied_caps(
                last.group(1), context[:last.start()], texts,
                symbols, functions, class_hint, depth + 1)
        return []
    # A predicate helper: every return path implies the cap,
    # or a negated cap check returns early before the end.
    call = re.fullmatch(
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::|\$this->)?"
        r"([A-Za-z_]\w*)\s*\(\s*\)", expr)
    if call and depth <= 2:
        cls = (call.group(1) or "").split("\\")[-1]
        options = list(functions.get(call.group(2)) or [])
        if cls in ("self", "static", "parent") or \
                expr.startswith("$this->"):
            cls = class_hint or ""
        if cls:
            options = [f for f in options
                       if f.get("class") == cls]
        if len(options) == 1:
            body = options[0]["body"]
            returns = re.findall(r"return\s+([^;]+);", body)
            if returns:
                cap_sets = [set(_reg_expr_implied_caps(
                    ret, body, texts, symbols, functions,
                    options[0].get("class"), depth + 1))
                    for ret in returns]
                if all(cap_sets):
                    return sorted(set.intersection(*cap_sets))
            guards = _reg_gates_at_site(
                body, len(body), "", 0, body, texts, symbols,
                functions, options[0].get("class"),
                depth=depth + 1)
            return sorted({g["detail"] for g in guards})
        return []
    # A bare boolean constant (optionally class-scoped).
    const = re.fullmatch(
        r"(?:[A-Za-z_][A-Za-z0-9_\\]*::)?"
        r"([A-Z][A-Z0-9_]{2,})", expr)
    if const:
        return _reg_constant_caps(
            const.group(1), texts, symbols, functions, depth)
    return []


def _reg_negated_implied_caps(cond, context, texts, symbols,
                              functions, class_hint, depth=0):
    # Capabilities guaranteed when cond evaluates false.
    cond = _strip_outer_parens((cond or "").strip())
    if not cond:
        return []
    ors = _reg_split_bool(cond, "||")
    if ors:
        out = []
        for part in ors:
            out.extend(_reg_negated_implied_caps(
                part, context, texts, symbols, functions,
                class_hint, depth))
        return sorted(set(out))
    ands = _reg_split_bool(cond, "&&")
    if ands:
        sets = [set(_reg_negated_implied_caps(
            part, context, texts, symbols, functions,
            class_hint, depth)) for part in ands]
        return sorted(set.intersection(*sets)) if sets else []
    if cond.startswith("!"):
        inner = _strip_outer_parens(cond[1:].strip())
        if inner.startswith("!"):
            return _reg_negated_implied_caps(
                inner[1:], context, texts, symbols, functions,
                class_hint, depth)
        return _reg_expr_implied_caps(
            inner, context, texts, symbols, functions,
            class_hint, depth)
    comp = re.fullmatch(
        r"(.+?)\s*(===|==|!==|!=)\s*(true|false)",
        cond, re.S | re.I)
    if comp:
        inner, op, val = comp.group(1), comp.group(2), \
            comp.group(3).lower()
        if (op in ("===", "==") and val == "false") or \
                (op in ("!==", "!=") and val == "true"):
            return _reg_expr_implied_caps(
                inner, context, texts, symbols, functions,
                class_hint, depth)
    return []


_REG_DEPTH_TOKEN_RE = re.compile(
    r"""'(?:\\[\s\S]|[^'\\])*'?|"(?:\\[\s\S]|[^"\\])*"?|\{|\}""",
)


def _reg_depth(body, offset):
    depth = 0
    for match in _REG_DEPTH_TOKEN_RE.finditer(body, 0, offset):
        token = match.group(0)
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
    return depth


def _reg_block_terminates(block):
    block = block.strip()
    if block.startswith("{"):
        inner = block[1:-1] if block.endswith("}") else block[1:]
        for match in _REG_TERMINATOR_RE.finditer(inner):
            if _reg_depth(inner, match.start()) == 0:
                return True
        return False
    return bool(_REG_TERMINATOR_RE.search(block))


def _reg_gates_at_site(body, offset, file, body_offset, text,
                       texts, symbols, functions, class_hint,
                       depth=0):
    guards = {}
    for cond, start, stop, block in _if_blocks(body, offset):
        caps, kind = [], None
        if start <= offset < stop:
            caps = _reg_expr_implied_caps(
                cond, body[:start], texts, symbols, functions,
                class_hint, depth)
            kind = "positive_if"
        elif offset >= stop and _reg_depth(body, start) == 0 \
                and _reg_block_terminates(block):
            caps = _reg_negated_implied_caps(
                cond, body[:start], texts, symbols, functions,
                class_hint, depth)
            kind = "early_return"
        for detail in caps:
            if detail not in guards:
                guards[detail] = {
                    "kind": "capability", "detail": detail,
                    "dominates": True,
                    "via": "registration_gate",
                    "gate_kind": kind,
                    "gate_expr": cond.strip()[:160],
                    "gate_site": "%s:%d" % (
                        file, line_of(text, body_offset + start)),
                }
    return list(guards.values())


_CALL_SITE_CACHE: dict[int, tuple[dict, dict]] = {}


def _call_site_cache(functions):
    key = id(functions)
    holder = _CALL_SITE_CACHE.get(key)
    if holder is not None and holder[0] is functions:
        return holder[1]
    if len(_CALL_SITE_CACHE) >= 4:
        _CALL_SITE_CACHE.clear()
    cache = {}
    _CALL_SITE_CACHE[key] = (functions, cache)
    return cache


def _reg_call_sites(fn, functions, texts):
    cache = _call_site_cache(functions)
    cached = cache.get(id(fn))
    if cached is not None:
        return cached
    sites = _reg_call_sites_uncached(fn, functions, texts)
    cache[id(fn)] = sites
    return sites


def _reg_call_sites_uncached(fn, functions, texts):
    name, cls = fn["name"], fn.get("class")
    sites, seen = [], set()

    def add(path, offset, need_class=False):
        if (path, offset) in seen:
            return
        text = texts[path]
        if re.search(r"function\s+&?\s*$",
                     text[max(0, offset - 24):offset]):
            return
        enclosing = _reg_enclosing(functions, path, offset)
        if enclosing is fn:
            return
        if need_class and (enclosing is None or
                           enclosing.get("class") != cls):
            return
        seen.add((path, offset))
        sites.append({"file": path, "offset": offset,
                      "enclosing": enclosing})

    for path, text in texts.items():
        if name not in text:
            continue
        if cls:
            for match in re.finditer(
                    r"\b" + re.escape(cls) + r"\s*::\s*" +
                    re.escape(name) + r"\s*\(", text):
                add(path, match.start())
            for match in re.finditer(
                    r"\b(?:self|static|parent)\s*::\s*" +
                    re.escape(name) + r"\s*\(", text):
                add(path, match.start(), need_class=True)
            for match in re.finditer(
                    r"\$this\s*->\s*" + re.escape(name) +
                    r"\s*\(", text):
                add(path, match.start(), need_class=True)
            if name == "__construct":
                for match in re.finditer(
                        r"\bnew\s+" + re.escape(cls) +
                        r"\s*\(", text):
                    add(path, match.start())
        else:
            for match in re.finditer(
                    r"(?<![\w$>:-])" + re.escape(name) +
                    r"\s*\(", text):
                add(path, match.start())
        # Dynamic dispatch naming the method: an ungated
        # dynamic path blocks caller propagation.
        for match in re.finditer(
                r"\bcall_user_func(?:_array)?\s*\([^;]*?"
                r"['\"]" + re.escape(name) + r"['\"]", text):
            segment = text[match.start():match.end()]
            strings = re.findall(
                r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]", segment)
            if cls and strings and strings[0] not in (cls, name) \
                    and "$this" not in segment \
                    and "::class" not in segment:
                continue
            add(path, match.start(),
                need_class="$this" in segment)
        # Hook registration naming this callback is a call
        # site: WordPress invokes it whether or not the
        # registering code was gated.
        for match in re.finditer(
                r"\b(?:add_action|add_filter)\s*\(", text):
            paren = match.end() - 1
            end = match_delim(text, paren, "(", ")")
            if end == -1:
                continue
            args = split_args(text[paren + 1:end - 1])
            if len(args) < 2:
                continue
            callback = args[1]
            if cls:
                hit = re.search(
                    r"['\"]" + re.escape(cls) + r"::" +
                    re.escape(name) + r"['\"]", callback) or \
                    re.search(
                        r"(?:\[|array\s*\()\s*(?:['\"]" +
                        re.escape(cls) + r"['\"]|" +
                        re.escape(cls) + r"::class|\$this|self::class)"
                        r"\s*,\s*['\"]" + re.escape(name) +
                        r"['\"]", callback)
                if hit:
                    add(path, match.start(),
                        need_class="$this" in callback or
                        "self::class" in callback)
            elif string_literal(callback) == name:
                add(path, match.start())
    return sites


def _reg_function_entry_guards(fn, functions, texts, symbols,
                               depth, seen):
    if depth > 2 or id(fn) in seen:
        return []
    sites = _reg_call_sites(fn, functions, texts)
    if not sites:
        return []
    per_site = []
    for site in sites:
        text = texts[site["file"]]
        site_fn = site["enclosing"]
        if site_fn:
            guards = _reg_gates_at_site(
                site_fn["body"],
                site["offset"] - site_fn["body_offset"],
                site["file"], site_fn["body_offset"], text,
                texts, symbols, functions,
                site_fn.get("class"))
        else:
            guards = _reg_gates_at_site(
                text, site["offset"], site["file"], 0, text,
                texts, symbols, functions, None)
        if not any(g["detail"] in _REG_ADMIN_CAPS
                   for g in guards) and site_fn:
            guards = guards + _reg_function_entry_guards(
                site_fn, functions, texts, symbols,
                depth + 1, seen | {id(fn)})
        if not guards:
            return []
        per_site.append({g["detail"]: g for g in guards})
    common = set.intersection(
        *[set(d) for d in per_site]) if per_site else set()
    out = []
    for detail in sorted(common):
        guard = dict(per_site[0][detail])
        guard["via"] = "registration_gate_caller"
        guard["caller_chain_depth"] = depth + 1
        out.append(guard)
    return out


def _registration_guards(entry, functions, texts, symbols):
    offset = entry.get("offset")
    if offset is None or entry.get("file") not in texts:
        return []
    text = texts[entry["file"]]
    fn = _reg_enclosing(functions, entry["file"], offset)
    if not fn:
        return _reg_gates_at_site(
            text, offset, entry["file"], 0, text, texts,
            symbols, functions, None)
    guards = _reg_gates_at_site(
        fn["body"], offset - fn["body_offset"], entry["file"],
        fn["body_offset"], text, texts, symbols, functions,
        fn.get("class"))
    if any(g["detail"] in _REG_ADMIN_CAPS for g in guards):
        return guards
    caller = _reg_function_entry_guards(
        fn, functions, texts, symbols, 0, set())
    return _dedupe_guards(caller + guards)


def scan_plugin(slug: str, version: str, files: dict[str, str],
                active_installs: int | None = None,
                timer: StageTimer | None = None) -> dict:
    timer = timer or StageTimer(enabled=False)
    functions: dict[str, list[dict]] = {}
    entries: list[dict] = []
    texts: dict[str, str] = {}
    with timer.time_stage("tokenize"):
        for path, raw in files.items():
            text = strip_comments(raw)
            texts[path] = text
            for fn in extract_functions(path, text):
                functions.setdefault(fn["name"], []).append(fn)
            entries.extend(extract_entrypoints(path, text))

    with timer.time_stage("index"):
        symbols = _symbol_table(files)
        hierarchy = _class_hierarchy(texts)
        property_classes = _property_class_hints(texts)
        filter_registry = _filter_registrations(
            texts, functions, hierarchy, property_classes)
        registration_index = _registration_index(
            texts, functions, hierarchy, property_classes)
    nonce_exposure_cache = {}
    candidates = []
    resolved = 0
    import time as _time
    _candidates_started = _time.perf_counter()
    for entry in entries:
        enclosing = _reg_enclosing(
            functions, entry["file"], entry.get("offset") or 0)
        registration_class = enclosing.get("class") \
            if enclosing else None
        entry = dict(entry)
        entry["callback"] = _normalize_callback_ref(
            entry["callback"], registration_class, hierarchy,
            property_classes)
        if entry.get("permission_callback_ref"):
            entry["permission_callback_ref"] = \
                _normalize_callback_ref(
                    entry["permission_callback_ref"],
                    registration_class, hierarchy,
                    property_classes)
        callback = entry["callback"]
        bodies: list[dict] = []
        if callback.get("closure_body") is not None:
            bodies.append({
                "name": "closure", "params": callback["params"],
                "body": callback["closure_body"],
                "body_offset": 0, "file": entry["file"],
                "text": strip_comments(files[entry["file"]])})
        elif callback.get("name"):
            bodies = _resolve_bodies(
                callback, functions, entry["file"],
                hierarchy=hierarchy)
        if bodies:
            resolved += 1
        perm_guards, perm_actor, perm_unresolved = \
            _permission_guards(
                entry, functions, symbols, texts,
                filter_registry, hierarchy)
        entry["permission_guards"] = perm_guards
        entry["permission_unresolved"] = perm_unresolved
        with timer.time_stage("guard_dominance"):
            reg_guards = _registration_guards(
                entry, functions, texts, symbols)
        entry["registration_guards"] = reg_guards
        if reg_guards:
            entry["registration_gate"] = reg_guards[0]
        if perm_actor:
            entry["actor"] = perm_actor
        for handler in bodies:
            findings = analyze_body(
                handler["body"], handler["file"],
                handler["text"], handler["body_offset"],
                functions=functions, symbols=symbols,
                class_hint=handler.get("class"),
                filter_registry=filter_registry,
                hierarchy=hierarchy, context=entry.get("kind"))
            findings.extend(_helper_findings(
                handler, functions, symbols,
                filter_registry, hierarchy,
                context=entry.get("kind")))
            for finding in findings:
                for guard in list(
                        entry.get("permission_guards") or []) + \
                        list(entry.get(
                            "registration_guards") or []) + \
                        list(finding["guards"]):
                    if guard["kind"] != "nonce":
                        continue
                    action = guard["detail"]
                    cache_key = (action, bool(guard.get("dynamic_action")))
                    if cache_key not in nonce_exposure_cache:
                        with timer.time_stage("guard_dominance"):
                            exposure = _nonce_exposure(
                                action, texts, functions, symbols,
                                filter_registry, hierarchy,
                                registration_index)
                        if guard.get("dynamic_action") and \
                                exposure["exposure"] == "unminted":
                            exposure["exposure"] = "unknown"
                        nonce_exposure_cache[cache_key] = exposure
                    guard.update(nonce_exposure_cache[cache_key])
                candidates.append(_candidate(
                    slug, version, active_installs, entry,
                    handler, finding))
    timer.record("candidates", _time.perf_counter() - _candidates_started)
    deduped = {c["candidate_id"]: c for c in candidates}
    return {
        "candidates": sorted(
            deduped.values(),
            key=lambda c: -c["static_confidence"]),
        "entrypoints": len(entries),
        "handlers_resolved": resolved,
    }


def _helper_findings(handler: dict,
                     functions: dict[str, list[dict]],
                     symbols: dict | None = None,
                     filter_registry: list | None = None,
                     hierarchy: dict | None = None,
                     context: str | None = None
                     ) -> list[dict]:
    """One level: handler calls helper(tainted) and helper
    sinks, or handler dispatches to a method that reads its
    own request source and sinks (background-process
    maybe_handle() -> $this->handle()). Method dispatch
    resolves through the handler class family, so an abstract
    handle() resolves to subclass overrides."""
    body = handler["body"]
    tainted = compute_taint(body)
    findings = []
    pattern = re.compile(
        r"(?:(\$this(?:->[A-Za-z_]\w*)?|"
        r"[A-Za-z_][A-Za-z0-9_\\]*)\s*(?:->|::)|"
        r"(?<![\w$>:-]))([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(body):
        prefix = match.group(1) or ""
        name = match.group(2)
        if name in OPTION_SINKS or name not in functions:
            continue
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        cls = prefix.split("\\")[-1]
        if prefix.startswith("$this->"):
            cls = _property_class_from_functions(
                functions, prefix.split("->")[-1],
                handler.get("class"), hierarchy) or ""
            if not cls:
                continue
        elif prefix == "$this" or cls in ("self", "static",
                                          "parent"):
            cls = handler.get("class") or ""
        elif not prefix:
            cls = ""
        options = list(functions[name])
        if cls:
            allowed = {cls} | set(
                _class_ancestors(hierarchy, cls)) | set(
                _class_descendants(hierarchy, cls))
            narrowed = [f for f in options
                        if f.get("class") in allowed]
            if narrowed:
                options = narrowed
            elif prefix:
                continue
            options = options[:4]
        else:
            options = options[:2]
        call_args = split_args(body[paren + 1:end - 1])
        for helper in options:
            if helper is handler:
                continue
            initial = {}
            for param, arg in zip(helper["params"], call_args):
                source = _source_of(arg, tainted)
                if source:
                    initial[param] = source
            helper_has_source = bool(
                SOURCE_RE.search(helper["body"])
                or REST_SOURCE_RE.search(helper["body"])
                or INPUT_RE.search(helper["body"]))
            if not initial and not helper_has_source:
                continue
            for finding in analyze_body(
                    helper["body"], helper["file"],
                    helper["text"], helper["body_offset"],
                    initial_taint=initial,
                    functions=functions, symbols=symbols,
                    class_hint=helper.get("class"),
                    filter_registry=filter_registry,
                    hierarchy=hierarchy, context=context):
                finding["via_helper"] = name
                finding["guards"] = _dedupe_guards(
                    guards_before(
                        body, match.start(), symbols,
                        functions, handler.get("class"),
                        filter_registry, hierarchy)
                    + _guard_helper_guards(
                        body, match.start(), functions,
                        handler["file"], symbols,
                        handler.get("class"),
                        filter_registry, hierarchy)
                    + finding["guards"])
                findings.append(finding)
    return findings


def _candidate(slug, version, installs, entry, handler,
               finding) -> dict:
    sink = {"target": finding["sink_target"],
            "site": finding["site"],
            "context_hint": "option_name"
            if finding["sink_arg"] == 0 else "option_value"}
    if finding["sink_arg"] is not None:
        sink["arg"] = finding["sink_arg"]
    literals = {}
    if finding["option_name"]:
        literals["option_name"] = finding["option_name"]
    literals["name_expr"] = finding["name_expr"]
    literals["value_expr"] = finding["value_expr"]
    guards = _dedupe_guards(
        list(entry.get("registration_guards") or [])
        + list(entry.get("permission_guards") or [])
        + list(finding["guards"]))
    for guard in guards:
        if guard["kind"] == "nonce":
            literals["nonce_action"] = guard["detail"]
    key = "|".join([slug, entry["id"], finding["site"],
                    str(finding["sink_arg"])])
    candidate = {
        "candidate_id": "cand-" + hashlib.sha256(
            key.encode()).hexdigest()[:16],
        "origin": "echograph_adapter",
        "plugin_slug": slug,
        "plugin_version": version,
        "actor": entry["actor"],
        "vuln_class_hint": "arbitrary_options_update",
        "entrypoint": {
            "kind": entry["kind"], "id": entry["id"],
            "callback": handler["name"],
            "callback_state": "resolved",
        },
        "source": {"kind": "rest_param"
                   if entry["kind"] == "rest" else "superglobal",
                   "path": finding["source_path"],
                   "type": "string"},
        "sink": sink,
        "static_path": ["request:" + finding["source_path"]]
                       + (["helper:" + finding["via_helper"]]
                          if finding.get("via_helper") else [])
                       + [finding["sink_target"]],
        "sanitizers_observed": finding["sanitizers"],
        "guards_observed": guards,
        "literals": literals,
        "parameters": [{"name": finding["source_path"],
                        "required": True, "type": "string"}],
        "static_confidence": finding["confidence"],
        "evidence_refs": [finding["site"],
                          "%s:%d" % (entry["file"],
                                     entry["line"])],
        "active_installs": installs,
    }
    if finding.get("name_control"):
        candidate["name_control"] = finding["name_control"]
    if entry.get("permission_callback"):
        candidate["entrypoint"]["permission_callback"] = \
            entry["permission_callback"]
    if entry.get("registration_gate"):
        candidate["entrypoint"]["registration_gate"] = \
            entry["registration_gate"]
    if entry.get("permission_unresolved"):
        candidate["entrypoint"]["permission_unresolved"] = True
        candidate["static_confidence"] = round(
            candidate["static_confidence"] * 0.8, 3)
    if finding["option_name"]:
        candidate["storage_container"] = \
            "option:" + finding["option_name"]
    return candidate


def read_plugin_zip(path: Path) -> dict[str, str]:
    files = {}
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            name = info.filename.replace("\\", "/")
            lowered = "/" + name.lower()
            if not name.lower().endswith(".php"):
                continue
            if any(skip in lowered for skip in SKIP_DIRS):
                continue
            segments = name.lower().split("/")
            if any(seg.startswith("vendor")
                   for seg in segments[:-1]):
                continue
            if info.file_size > MAX_PHP_BYTES:
                continue
            try:
                files[name] = archive.read(info).decode(
                    "utf-8", "replace")
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue
    return files


def scan_corpus(plugins_dir: str | Path, installs: dict,
                min_installs: int = 1000,
                slugs: set[str] | None = None,
                timer: StageTimer | None = None) -> dict:
    from .scope import scope_record
    timer = timer or StageTimer()
    normalized_installs = {}
    for raw_slug, value in installs.items():
        try:
            normalized_installs[normalize_plugin_slug(raw_slug)] = value
        except ValueError:
            continue
    installs = normalized_installs
    normalized_slugs = None
    if slugs:
        normalized_slugs = {
            normalize_plugin_slug(slug) for slug in slugs}
    candidates = []
    stats = {"plugins_scanned": 0, "php_files": 0,
             "entrypoints": 0, "handlers_resolved": 0,
             "zips_skipped_below_min": 0, "zip_errors": {}}
    for zip_path in sorted(Path(plugins_dir).glob("*.zip")):
        slug, version = slug_version_from_filename(
            zip_path.name, installs)
        count = installs.get(slug)
        if isinstance(count, dict):
            count = count.get("active_installs")
        if normalized_slugs and slug not in normalized_slugs:
            continue
        if count is None or int(count) < min_installs:
            stats["zips_skipped_below_min"] += 1
            continue
        timer.start_plugin(slug)
        try:
            with timer.time_stage("read"):
                files = read_plugin_zip(zip_path)
        except (zipfile.BadZipFile, OSError) as exc:
            stats["zip_errors"][zip_path.name] = str(exc)
            timer.finish_plugin()
            continue
        result = scan_plugin(slug, version, files, int(count), timer=timer)
        timer.finish_plugin(source_bytes=sum(len(v.encode("utf-8")) for v in files.values()))
        stats["plugins_scanned"] += 1
        stats["php_files"] += len(files)
        stats["entrypoints"] += result["entrypoints"]
        stats["handlers_resolved"] += result["handlers_resolved"]
        candidates.extend(result["candidates"])
    scoped = [(scope_record(c, installs, min_installs), c)
              for c in candidates]
    scoped.sort(key=lambda pair: -pair[0]["score"])
    summary = dict(stats)
    summary["timings"] = timer.report()
    summary["candidates"] = len(candidates)
    summary["in_scope"] = sum(
        1 for row, _ in scoped if row["verdict"] == "in_scope")
    summary["in_scope_weak"] = sum(
        1 for row, _ in scoped
        if row["verdict"] == "in_scope_weak")
    summary["out_of_scope_actor"] = sum(
        1 for row, _ in scoped
        if row["verdict"] == "out_of_scope_actor")
    summary["name_control_counts"] = {}
    for cand in candidates:
        kind = (cand.get("name_control") or {}).get(
            "kind", "value_only")
        summary["name_control_counts"][kind] = \
            summary["name_control_counts"].get(kind, 0) + 1
    summary["in_scope_by_plugin"] = {}
    for row, _cand in scoped:
        if row["verdict"] == "in_scope":
            slug_key = row["plugin_slug"]
            summary["in_scope_by_plugin"][slug_key] = \
                summary["in_scope_by_plugin"].get(slug_key, 0) + 1
    seen_sinks = set()
    top_scoped = []
    sink_entrypoints: dict[tuple, int] = {}
    for row, cand in scoped:
        key = (cand["plugin_slug"], cand["sink"]["site"],
               cand["sink"].get("arg"))
        sink_entrypoints[key] = sink_entrypoints.get(key, 0) + 1
    for row, cand in scoped:
        key = (cand["plugin_slug"], cand["sink"]["site"],
               cand["sink"].get("arg"))
        if key in seen_sinks:
            continue
        seen_sinks.add(key)
        top_scoped.append((row, cand))
    summary["unique_sinks"] = len(seen_sinks)
    summary["top"] = [{
        "plugin_slug": row["plugin_slug"],
        "active_installs": row["active_installs"],
        "verdict": row["verdict"], "strength": row["strength"],
        "actor": row["actor_requirement"], "score": row["score"],
        "entrypoint": cand["entrypoint"]["id"],
        "sink": cand["sink"]["target"],
        "site": cand["sink"]["site"],
        "option_name": (cand.get("literals") or {})
                       .get("option_name"),
        "source_path": cand["source"]["path"],
        "name_control": (cand.get("name_control") or {})
                        .get("kind"),
        "name_expr": (cand.get("literals") or {})
                     .get("name_expr"),
        "guards": ["%s:%s%s" % (
            g["kind"], g["detail"],
            "" if g.get("dominates") else " (non-dominating)")
            for g in cand.get("guards_observed") or []],
        "permission_callback": cand["entrypoint"].get(
            "permission_callback"),
        "permission_unresolved": cand["entrypoint"].get(
            "permission_unresolved", False),
        "candidate_id": cand["candidate_id"],
        "sink_entrypoints": sink_entrypoints[(
            cand["plugin_slug"], cand["sink"]["site"],
            cand["sink"].get("arg"))],
    } for row, cand in top_scoped[:25]]
    return {"candidates": candidates, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="echograph-candidates")
    parser.add_argument("--plugins-dir", required=True)
    parser.add_argument("--installs", default="installs.json")
    parser.add_argument("--min-installs", type=int, default=1000)
    parser.add_argument("--slug", action="append", default=None,
                        help="restrict to slug (repeatable)")
    parser.add_argument("--out", default="candidates.jsonl")
    args = parser.parse_args(argv)
    installs = json.loads(Path(args.installs).read_text(
        encoding="utf-8"))
    result = scan_corpus(args.plugins_dir, installs,
                         args.min_installs,
                         set(args.slug) if args.slug else None)
    with open(args.out, "w", encoding="utf-8") as handle:
        for candidate in result["candidates"]:
            handle.write(json.dumps(candidate, sort_keys=True)
                         + "\n")
    print(json.dumps(result["summary"], indent=2,
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
