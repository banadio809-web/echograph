"""Registration guards for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): capability
gates dominating add_action/add_filter/rest registration sites,
constant-capability provenance, implied-capability reasoning, and
caller-chain propagation. References into guards/proofs/filters/
textutil are direct. No behaviour change.
"""
from __future__ import annotations

import re

from .filters import _class_hierarchy, _filter_override_true, _filter_registry_for_texts
from .guards import _capability_detail, _dedupe_guards, _if_blocks
from .proofs import _parse_call_expr
from .taint import _strip_outer_parens
from .textutil import line_of, match_delim, split_args, string_literal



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
