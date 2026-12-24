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

def strip_comments(text: str) -> str:
    out = []
    i, n = 0, len(text)
    quote = None
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            out.append("".join("\n" if c == "\n" else " "
                               for c in text[i:end]))
            i = end
            continue
        if text.startswith("//", i) or ch == "#":
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def match_delim(text: str, start: int, open_ch: str,
                close_ch: str) -> int:
    """Index just past the matching close, or -1."""
    depth = 0
    quote = None
    i = start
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
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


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
            r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)[^;{]*\{",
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
        for raw in split_args(match.group(2)):
            var = re.search(r"\$([A-Za-z_][A-Za-z0-9_]*)", raw)
            if var:
                params.append(var.group(1))
        owner = None
        for start, stop, class_name in classes:
            if start < match.start() < stop:
                owner = class_name
        functions.append({
            "name": match.group(1), "params": params,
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
    strings = re.findall(r"['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
                         expr)
    if strings and ("array" in expr or expr.startswith("[")):
        result = {"name": strings[-1], "raw": expr[:120]}
        # array('ClassName', 'method') / array(ClassName::class, ...)
        if len(strings) >= 2 and strings[0] != strings[-1]:
            result["class_hint"] = strings[0]
        cls = re.search(r"([A-Za-z_][A-Za-z0-9_]*)::class", expr)
        if cls:
            result["class_hint"] = cls.group(1)
        # array($this->prop, 'method'): object class unknown,
        # resolution must not borrow a same-named method.
        if re.search(r"\$this->[A-Za-z_]", expr):
            result["object_unknown"] = True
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
        options = args[2]
        callback_expr = _array_value(options, "callback")
        if callback_expr is None:
            continue
        perm_expr = _array_value(options, "permission_callback")
        perm = None
        perm_ref = None
        if perm_expr is not None:
            perm = string_literal(perm_expr) or \
                perm_expr.strip()[:160]
            perm_ref = parse_callback(perm_expr)
        ns_label = namespace if namespace is not None else \
            args[0].strip()[:60]
        route_label = route if route is not None else \
            args[1].strip()[:60]
        entries.append({
            "kind": "rest",
            "id": (ns_label.rstrip("/") + "/" +
                   route_label.lstrip("/")),
            "namespace_resolved": namespace is not None,
            "actor": "anonymous" if perm in (None, "__return_true")
                     else "subscriber",
            "permission_callback": perm,
            "permission_callback_ref": perm_ref,
            "permission_callback_expr": perm_expr,
            "callback": parse_callback(callback_expr),
            "file": path, "line": line_of(text, match.start()),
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
                           depth: int = 0) -> list[str]:
    """Quoted strings a helper returns, following one level
    of array_keys(self::defaults()) style delegation."""
    if not functions or depth > 2:
        return []
    out: list[str] = []
    for fn in (functions.get(name) or [])[:2]:
        for match in re.finditer(r"return\s+(.+?);",
                                 fn["body"], re.S):
            expr = match.group(1)
            keys_call = re.search(
                r"array_keys\s*\(\s*(?:[A-Za-z_\\]+::|"
                r"\$this->|self::)?([A-Za-z_]\w*)\s*\(", expr)
            if keys_call:
                for sub in (functions.get(keys_call.group(1))
                            or [])[:2]:
                    out.extend(_array_keys_of(sub["body"]))
                continue
            if "=>" in expr:
                out.extend(_array_keys_of(expr))
            else:
                out.extend(_quoted_strings(expr))
    return sorted(set(out))


def _resolve_allowlist_expr(expr: str, body: str, offset: int,
                            functions: dict | None,
                            depth: int = 0) -> list[str]:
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
                    depth + 1)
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
                functions, depth + 1)
        return []
    call = re.search(r"(?:[A-Za-z_\\]+::|\$this->|self::|"
                     r"static::)?([A-Za-z_]\w*)\s*\(", expr)
    if call and ("::" in expr or "->" in expr
                 or expr.startswith(call.group(1))):
        return _method_return_strings(call.group(1), functions)
    return []


def _check_dominates(body: str, offset: int,
                     needles: list[str]) -> bool:
    return _guard_dominates(body, offset, needles)


def _allowlist_for(var: str, body: str, sink_offset: int,
                   functions: dict | None = None):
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
                source, body, pos, functions)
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
                          functions: dict | None = None) -> dict:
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
                                   functions)
            if found is not None:
                allowed, source = found
                return {"kind": "allowlisted",
                        "allowlist": allowed,
                        "allowlist_source": source,
                        "detail": "$" + var}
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
                depth + 1, seen, functions)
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
            depth + 1, seen | {var},
                functions)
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
                sink_offset, depth + 1, seen, functions)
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
            depth + 1, seen, functions)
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
                depth + 1, seen, functions)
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


def _condition_negated(cond: str, needle: str) -> bool:
    idx = cond.find(needle)
    if idx == -1:
        return False
    before = cond[max(0, idx - 12):idx]
    after = cond[idx:idx + 80]
    return ("!" in before or "false" in after.split(")")[0]
            and ("==" in after or "===" in after
                 or "!=" in after))


def _guard_dominates(body: str, offset: int,
                     needles: list[str]) -> bool:
    """A guard dominates the sink when the sink sits inside
    its positive branch, or after its negated terminating
    branch, or the check is followed by or-die."""
    for needle in needles:
        for cond, start, stop, block in _if_blocks(body, offset):
            if needle not in cond:
                continue
            negated = _condition_negated(cond, needle)
            if start <= offset < stop and not negated:
                return True
            if offset >= stop and negated and \
                    TERMINATOR_RE.search(block):
                return True
    return False


def _capability_detail(expr: str, symbols: dict | None,
                       functions: dict | None = None,
                       class_hint: str | None = None,
                       _depth: int = 0) -> str:
    """Literal cap, resolved property/constant/method cap,
    apply_filters default, or a dynamic: marker scope must
    not treat as above-low."""
    expr = (expr or "").strip()
    expr = re.sub(r"^\(\s*(?:string|strval)\s*\)\s*",
                  "", expr)
    literal = string_literal(expr)
    if literal is not None:
        return literal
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
        r"(?:([A-Za-z_][A-Za-z0-9_\\]*)::|\$this->)"
        r"([A-Za-z_]\w*)\s*\(.*\)"
        r"|([A-Za-z_]\w*)\s*\(.*\)", expr, re.S)
    if call and functions and _depth <= 3:
        name = call.group(2) or call.group(3)
        if name not in ("apply_filters", "current_user_can",
                        "get_option", "sprintf"):
            cls = (call.group(1) or "").split("\\")[-1]
            if cls in ("self", "static", "parent") or \
                    (not cls and expr.startswith("$this->")):
                cls = class_hint or ""
            options = functions.get(name) or []
            if cls:
                options = [f for f in options
                           if f.get("class") == cls]
            values = set()
            unresolved = not options or len(options) > 4
            for fn in options[:4]:
                returns = re.findall(
                    r"return\s+(.+?);", fn["body"], re.S)
                if not returns:
                    unresolved = True
                    continue
                for ret in returns:
                    value = _capability_detail(
                        ret.strip(), symbols, functions,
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
                  class_hint: str | None = None) -> list[dict]:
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
        needles = ["current_user_can"]
        assign = re.search(
            r"\$([A-Za-z_]\w*)\s*=\s*[^;]*$",
            head[:match.start()])
        if assign:
            needles.append("$" + assign.group(1))
        after = body[end:end + 80]
        or_die = bool(re.match(
            r"\s*(\|\||or)\s*(wp_die|die|exit)", after))
        guards.append({
            "kind": "capability", "detail": detail,
            "dominates": or_die or _guard_dominates(
                body, offset, needles)})
    for fn in ("check_ajax_referer", "check_admin_referer"):
        for match in re.finditer(
                fn + r"\s*\(\s*['\"]([^'\"]+)['\"]"
                r"(\s*\.)?", head):
            detail = match.group(1) + ("*" if match.group(2)
                                       else "")
            guards.append({"kind": "nonce", "detail": detail,
                           "dominates": True})
    for match in re.finditer(
            r"wp_verify_nonce\s*\([^,]+,\s*['\"]([^'\"]+)['\"]"
            r"(\s*\.)?", head):
        detail = match.group(1) + ("*" if match.group(2)
                                   else "")
        guards.append({
            "kind": "nonce", "detail": detail,
            "dominates": _guard_dominates(
                body, offset, ["wp_verify_nonce"])})
    return _dedupe_guards(guards)


GUARD_NAME_RE = re.compile(
    r"check|verify|guard|auth|permission|nonce|capabilit|"
    r"require|is_admin|can_manage|can_edit", re.I)


def _resolve_bodies(ref: dict | None, functions: dict,
                    entry_file: str,
                    strict: bool = False) -> list[dict]:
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
        by_class = [f for f in options
                    if f.get("class") == hint]
        if by_class:
            options = by_class
        elif strict:
            return []
    same_file = [f for f in options if f["file"] == entry_file]
    if strict:
        # array($this->handler, 'check_permissions') must not
        # borrow an unrelated same-named method, in this file
        # or another. Ambiguity is unresolved, not anonymous.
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
                            class_hint: str | None = None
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
        guards.append({"kind": "capability",
                       "detail": _capability_detail(
                           args[0], symbols, functions,
                           class_hint),
                       "dominates": dominates, "via": via})
    for fn in ("check_ajax_referer", "check_admin_referer"):
        for match in re.finditer(
                fn + r"\s*\(\s*['\"]([^'\"]+)['\"]"
                r"(\s*\.)?", body):
            guards.append({"kind": "nonce",
                           "detail": match.group(1) + (
                               "*" if match.group(2) else ""),
                           "dominates": True, "via": via})
    for match in re.finditer(
            r"wp_verify_nonce\s*\([^,]+,\s*['\"]([^'\"]+)['\"]"
            r"(\s*\.)?", body):
        guards.append({"kind": "nonce",
                       "detail": match.group(1) + (
                           "*" if match.group(2) else ""),
                       "dominates": dominates, "via": via})
    return guards


def _guard_helper_guards(body: str, offset: int,
                         functions: dict | None,
                         file: str | None = None,
                         symbols: dict | None = None
                         ) -> list[dict]:
    """Guards enforced by a helper the handler calls first,
    e.g. $this->verify_request() that dies on failure, or
    if (!$this->can_manage()) return;"""
    if not functions:
        return []
    head = body[:offset]
    guards = []
    for match in re.finditer(
            r"(?:->|::|(?<![\w$]))"
            r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", head):
        name = match.group(1)
        if name in OPTION_SINKS or name not in functions:
            continue
        if not GUARD_NAME_RE.search(name):
            continue
        window = head[max(0, match.start() - 40):match.start()]
        in_if = "if" in window
        options = functions[name]
        same = [f for f in options if f["file"] == file] \
            if file else []
        helpers = same or options[:2]
        if not same and len(options) > 1:
            cap_sets = [set(re.findall(
                r"current_user_can\s*\(\s*['\"]([a-z_]+)",
                f["body"])) for f in options]
            if not cap_sets or not all(
                    s == cap_sets[0] and s for s in cap_sets):
                continue
        for helper in helpers:
            helper_body = helper["body"]
            dies = bool(re.search(
                r"wp_die|wp_send_json_error|check_ajax_referer|"
                r"check_admin_referer|\bdie\b|\bexit\b",
                helper_body))
            guards.extend(_body_capability_guards(
                helper_body, dominates=in_if or dies,
                via=name, symbols=symbols,
                functions=functions,
                class_hint=helper.get("class")))
    return guards


def _permission_guards(entry: dict, functions: dict,
                       symbols: dict | None = None):
    """Resolve a REST permission_callback. Returns
    (guards, actor_override, unresolved)."""
    perm = entry.get("permission_callback")
    if perm in (None, "__return_true"):
        return [], None, False
    expr = entry.get("permission_callback_expr") or ""
    guards = _body_capability_guards(
        expr, True, "permission_callback", symbols, functions)
    if guards:
        return guards, None, False
    bodies = _resolve_bodies(
        entry.get("permission_callback_ref"), functions,
        entry["file"], strict=True)
    if not bodies:
        return [], None, True
    actor = None
    for body in bodies:
        guards.extend(_body_capability_guards(
            body["body"], True, "permission_callback",
            symbols, functions))
    if len(bodies) == 1:
        only = bodies[0]["body"]
        if re.search(r"return\s+true\s*;", only) and \
                "current_user_can" not in only and \
                "is_user_logged_in" not in only and \
                "return false" not in only:
            actor = "anonymous"
    return guards, actor, False


def _dedupe_guards(guards: list[dict]) -> list[dict]:
    seen, unique = set(), []
    for guard in guards:
        key = (guard["kind"], guard["detail"],
               guard["dominates"])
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
                         symbols: dict | None) -> str | None:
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
                 class_hint: str | None = None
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
            name_expr, body, text, match.start(), symbols)
        name_control = None
        if name_source:
            sink_arg, source_path = 0, name_source
            name_control = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions)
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
                functions=functions)
            if probe["kind"] == "allowlisted":
                name_control = probe
        else:
            sink_arg = None
            source_path = next(iter(tainted.values()), "request")
            confidence = 0.4
            probe = classify_name_control(
                name_expr, body, tainted, match.start(),
                functions=functions)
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
                              functions, class_hint)
                + _guard_helper_guards(body, match.start(),
                                       functions, file,
                                       symbols)),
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
    for slug in sorted(installs, key=len, reverse=True):
        if stem == slug:
            return slug, "unknown"
        if stem.startswith(slug + "."):
            return slug, stem[len(slug) + 1:]
        if stem.startswith(slug + "-"):
            tail = stem[len(slug) + 1:]
            if re.match(r"^\d", tail):
                return slug, tail
    match = re.match(r"^(.+?)[.-](\d[\w.]*)$", stem)
    if match:
        return match.group(1), match.group(2)
    return stem, "unknown"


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
    r"\b(return|wp_die|die|exit|throw)\b")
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


def _reg_enclosing(functions, file, offset):
    best = None
    for lst in functions.values():
        for fn in lst:
            if fn.get("file") != file:
                continue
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


def _reg_depth(body, offset):
    depth, quote = 0, None
    for i, ch in enumerate(body[:offset]):
        if quote:
            if ch == quote and body[i - 1] != "\\":
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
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


def _reg_call_sites(fn, functions, texts):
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
                active_installs: int | None = None) -> dict:
    functions: dict[str, list[dict]] = {}
    entries: list[dict] = []
    texts: dict[str, str] = {}
    for path, raw in files.items():
        text = strip_comments(raw)
        texts[path] = text
        for fn in extract_functions(path, text):
            functions.setdefault(fn["name"], []).append(fn)
        entries.extend(extract_entrypoints(path, text))

    symbols = _symbol_table(files)
    candidates = []
    resolved = 0
    for entry in entries:
        callback = entry["callback"]
        bodies: list[dict] = []
        if callback.get("closure_body") is not None:
            bodies.append({
                "name": "closure", "params": callback["params"],
                "body": callback["closure_body"],
                "body_offset": 0, "file": entry["file"],
                "text": strip_comments(files[entry["file"]])})
        elif callback.get("name"):
            bodies = _resolve_bodies(callback, functions,
                                     entry["file"])
        if bodies:
            resolved += 1
        perm_guards, perm_actor, perm_unresolved = \
            _permission_guards(entry, functions, symbols)
        entry = dict(entry)
        entry["permission_guards"] = perm_guards
        entry["permission_unresolved"] = perm_unresolved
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
                class_hint=handler.get("class"))
            findings.extend(_helper_findings(
                handler, functions, symbols))
            for finding in findings:
                candidates.append(_candidate(
                    slug, version, active_installs, entry,
                    handler, finding))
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
                     symbols: dict | None = None
                     ) -> list[dict]:
    """One level: handler calls helper(tainted) and helper sinks."""
    body = handler["body"]
    tainted = compute_taint(body)
    if not tainted and not SOURCE_RE.search(body):
        return []
    findings = []
    for match in re.finditer(
            r"(?<![\w$>:-])([A-Za-z_][A-Za-z0-9_]*)\s*\(", body):
        name = match.group(1)
        if name in OPTION_SINKS or name not in functions:
            continue
        paren = match.end() - 1
        end = match_delim(body, paren, "(", ")")
        if end == -1:
            continue
        call_args = split_args(body[paren + 1:end - 1])
        for helper in functions[name][:2]:
            initial = {}
            for param, arg in zip(helper["params"], call_args):
                source = _source_of(arg, tainted)
                if source:
                    initial[param] = source
            if not initial:
                continue
            for finding in analyze_body(
                    helper["body"], helper["file"],
                    helper["text"], helper["body_offset"],
                    initial_taint=initial,
                    functions=functions, symbols=symbols,
                    class_hint=helper.get("class")):
                finding["via_helper"] = name
                # Guards in the handler before the call count.
                finding["guards"] = _dedupe_guards(
                    guards_before(body, match.start(), symbols,
                                  functions,
                                  handler.get("class"))
                    + _guard_helper_guards(
                        body, match.start(), functions,
                        handler["file"], symbols)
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
                slugs: set[str] | None = None) -> dict:
    from .scope import scope_record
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
        if slugs and slug not in slugs:
            continue
        if count is None or int(count) < min_installs:
            stats["zips_skipped_below_min"] += 1
            continue
        try:
            files = read_plugin_zip(zip_path)
        except (zipfile.BadZipFile, OSError) as exc:
            stats["zip_errors"][zip_path.name] = str(exc)
            continue
        result = scan_plugin(slug, version, files, int(count))
        stats["plugins_scanned"] += 1
        stats["php_files"] += len(files)
        stats["entrypoints"] += result["entrypoints"]
        stats["handlers_resolved"] += result["handlers_resolved"]
        candidates.extend(result["candidates"])
    scoped = [(scope_record(c, installs, min_installs), c)
              for c in candidates]
    scoped.sort(key=lambda pair: -pair[0]["score"])
    summary = dict(stats)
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
