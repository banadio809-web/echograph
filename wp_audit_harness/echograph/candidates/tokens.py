"""Token guards for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): provided/secret
token extraction, nonempty proofs, and token guards derived from
predicates before sinks and in helper bodies. References into
proofs/guards/filters/textutil are direct; the registration bool
splitter still in _core is late-bound. No behaviour change.
"""
from __future__ import annotations

import re

from .filters import _class_ancestors
from .proofs import (
    _CREDENTIAL_RE, _call_span, _norm_expr, _parse_call_expr,
    _return_exprs, _strip_casts,
)
from .guards import _dedupe_guards, _guard_dominates, _if_blocks
from .proofs import _atom_variants, _body_guard_guarantee, _die_short_circuit
from .taint import _assignments
from .textutil import _split_top, string_literal


def _reg_split_bool(expr, op):
    from .registration import _reg_split_bool as _f
    return _f(expr, op)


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
