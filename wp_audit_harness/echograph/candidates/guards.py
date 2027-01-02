"""Guard dominance and capability analysis for echograph candidates.

Verbatim extraction from candidates/_core.py (S5): if-block
scanning, guard implication/dominance, role/capability primitives,
guards_before, body/helper capability guards, and permission guard
resolution. Cross-references to not-yet-extracted helpers (proofs,
filters, tokens, registration) are late-bound imports from _core so
behaviour is identical. No behaviour change.
"""
from __future__ import annotations

import re

from .textutil import match_delim, split_args, string_literal
from .taint import _strip_outer_parens
from policies.constants import OPTION_SINKS


def _norm_expr(expr):
    from .proofs import _norm_expr as _f
    return _f(expr)


def _strip_casts(expr):
    from .proofs import _strip_casts as _f
    return _f(expr)


def _parse_call_expr(expr):
    from .proofs import _parse_call_expr as _f
    return _f(expr)


def _reg_split_bool(expr, op):
    from .registration import _reg_split_bool as _f
    return _f(expr, op)


def _reg_block_terminates(block):
    from .registration import _reg_block_terminates as _f
    return _f(block)


def _reg_depth(body, offset):
    from .registration import _reg_depth as _f
    return _f(body, offset)


def _atom_variants(*args, **kwargs):
    from .proofs import _atom_variants as _f
    return _f(*args, **kwargs)


def _call_span(text, start):
    from .proofs import _call_span as _f
    return _f(text, start)


def _die_short_circuit(body, start, end):
    from .proofs import _die_short_circuit as _f
    return _f(body, start, end)


def _enclosing_apply_filters(body, start, end):
    from .proofs import _enclosing_apply_filters as _f
    return _f(body, start, end)


def _filter_callback_literals(*args, **kwargs):
    from .filters import _filter_callback_literals as _f
    return _f(*args, **kwargs)


def _filter_override_true(*args, **kwargs):
    from .filters import _filter_override_true as _f
    return _f(*args, **kwargs)


def _nonce_action_detail(*args, **kwargs):
    from .proofs import _nonce_action_detail as _f
    return _f(*args, **kwargs)


def _token_guards_before(*args, **kwargs):
    from .tokens import _token_guards_before as _f
    return _f(*args, **kwargs)


def _unconditional_before(body, call_offset, sink_offset):
    from .proofs import _unconditional_before as _f
    return _f(body, call_offset, sink_offset)


def _class_ancestors(hierarchy, cls):
    from .filters import _class_ancestors as _f
    return _f(hierarchy, cls)


def _body_guard_guarantee(*args, **kwargs):
    from .proofs import _body_guard_guarantee as _f
    return _f(*args, **kwargs)


def _call_bindings(fn, call_args, outer_bindings=None):
    from .proofs import _call_bindings as _f
    return _f(fn, call_args, outer_bindings)


def _class_descendants(hierarchy, cls):
    from .proofs import _class_descendants as _f
    return _f(hierarchy, cls)


def _property_class_from_functions(functions, prop, class_hint=None, hierarchy=None):
    from .proofs import _property_class_from_functions as _f
    return _f(functions, prop, class_hint, hierarchy)


def _token_guards_in_body(body, via, symbols=None, functions=None, hierarchy=None, class_hint=None, bindings=None, context=None):
    from .tokens import _token_guards_in_body as _f
    return _f(body, via, symbols, functions, hierarchy, class_hint, bindings=bindings, context=context)


def _return_exprs(body):
    from .proofs import _return_exprs as _f
    return _f(body)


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
