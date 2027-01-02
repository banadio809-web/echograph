"""Filter registry for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): which
add_filter tags can match a call site, callback return values,
filter override / literal resolution, and apply_filters tag
stripping. References into proofs/guards/textutil are direct;
registration helpers still in _core are late-bound. No behaviour
change.
"""
from __future__ import annotations

import re

from .guards import _resolve_bodies as _resolve_bodies
from .proofs import _parse_call_expr as _parse_call_expr, _strip_casts
from .textutil import (
    _split_top, line_of, match_delim, parse_callback, split_args,
    string_literal,
)


def _reg_enclosing(functions, file, offset):
    from .registration import _reg_enclosing as _f
    return _f(functions, file, offset)


def _reg_depth(body, offset):
    from .registration import _reg_depth as _f
    return _f(body, offset)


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


def _is_boolean_literal(expr: str) -> bool | None:
    """Check if expr is a boolean literal (true/false) and return its value."""
    lowered = expr.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def _is_integer_literal(expr: str) -> int | None:
    """Check if expr is an integer literal and return its parsed value."""
    import re
    if re.fullmatch(r"-?\d+", expr):
        return int(expr)
    return None


def _resolve_call_expr(expr: str, specials: dict) -> int | None:
    """Parse expr as a call and return the special value if recognized."""
    from .proofs import _parse_call_expr
    call = _parse_call_expr(expr)
    if call and call[0] in specials:
        return specials[call[0]]
    return None


def _callback_return_values(ref, functions, file, hierarchy=None):
    """Set of literal return values when every return path of
    the callback is a literal / __return_* helper, else None."""
    from .guards import _resolve_bodies
    if isinstance(ref, str):
        ref = {"name": ref, "raw": ref}
    if not isinstance(ref, dict) or not ref:
        return None
    name = ref.get("name")
    if name is not None and not isinstance(name, str):
        return None
    specials = {"__return_true": True, "__return_false": False,
                "__return_zero": 0,
                "__return_empty_string": "",
                "__return_empty_array": []}
    dynamic_specials = {
        "current_user_can": "capability",
        "current_user_can_any_role": "capability",
    }
    if name in dynamic_specials:
        return None
    if name in specials:
        value = specials[name]
        if not isinstance(value, (str, int, bool)):
            return None
        return {value}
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
                continue
            boolean = _is_boolean_literal(expr)
            if boolean is not None:
                values.add(boolean)
                continue
            integer = _is_integer_literal(expr)
            if integer is not None:
                values.add(integer)
                continue
            if _resolve_call_expr(expr, dynamic_specials) is not None:
                return None
            special_value = _resolve_call_expr(expr, specials)
            if special_value is None:
                return None
            if not isinstance(special_value, (str, int, bool)):
                return None
            values.add(special_value)
    return values if values else None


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
