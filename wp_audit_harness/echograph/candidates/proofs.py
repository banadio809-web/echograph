"""Guard proof helpers for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): expression
normalisation, call-span parsing, atom variants, known-truth and
guard-guarantee proofs behind the capability/nonce dominance
checks. Cross-references to filters/tokens/registration helpers
still in _core are late-bound; references into guards/taint/
textutil are direct imports. No behaviour change.
"""
from __future__ import annotations

import re

from .guards import _else_block, _guard_dominates, _if_blocks, _implies_false, _implies_true
from .taint import _assignments, _strip_outer_parens
from .textutil import _split_top, match_delim, split_args, string_literal


def _class_ancestors(hierarchy, cls):
    from .filters import _class_ancestors as _f
    return _f(hierarchy, cls)


def _last_assignment(*args, **kwargs):
    from .tokens import _last_assignment as _f
    return _f(*args, **kwargs)


def _reg_split_bool(expr, op):
    from .registration import _reg_split_bool as _f
    return _f(expr, op)


def _reg_expr_never_true(expr):
    from .registration import _reg_expr_never_true as _f
    return _f(expr)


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
