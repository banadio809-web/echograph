"""Taint tracking for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): request-taint
propagation through assignments and foreach, source classification,
allowlist resolution, and name-control classification for option
sinks. Cross-package references are resolved via _imports (filters /
proofs helpers) to keep behaviour identical; see _core for the rest
of the scan. No behaviour change.
"""
from __future__ import annotations

import re

from .textutil import (
    _split_top, match_delim, split_args, string_literal,
)

SOURCE_RE = re.compile(
    r"\$_(POST|GET|REQUEST|COOKIE|FILES)\s*"
    r"(?:\[\s*['\"]([^'\"]+)['\"]\s*\])?")
REST_SOURCE_RE = re.compile(
    r"->\s*(get_param|get_json_params|get_body_params|"
    r"get_params)\s*\(\s*(?:['\"]([^'\"]+)['\"])?")
INPUT_RE = re.compile(r"php://input")
SKIP_DIRS = ("/vendor/", "/node_modules/", "/tests/",
             "/test/", "/languages/")
MAX_PHP_BYTES = 2_000_000


def _strip_apply_filter_tags(expr):  # late import: filters live in _core for now
    from .filters import _strip_apply_filter_tags as _f
    return _f(expr)


def _guard_dominates(*args, **kwargs):
    from .guards import _guard_dominates as _f
    return _f(*args, **kwargs)


def _parse_call_expr(expr):
    from .proofs import _parse_call_expr as _f
    return _f(expr)


def _strip_casts(expr):
    from .proofs import _strip_casts as _f
    return _f(expr)


def _matching_filters(*args, **kwargs):
    from .filters import _matching_filters as _f
    return _f(*args, **kwargs)


def _filter_callback_literals(*args, **kwargs):
    from .filters import _filter_callback_literals as _f
    return _f(*args, **kwargs)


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
