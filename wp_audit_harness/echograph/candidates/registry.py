"""Plugin registry tables for the echograph candidates package.

Verbatim extraction from candidates/_core.py (S5): the symbol
table (unambiguous constants/properties) and option-name
resolution through filters/constants. No behaviour change.
"""
from __future__ import annotations

import re

from .filters import (
    _filter_callback_literals,
    _matching_filters,
)
from .proofs import _parse_call_expr, _strip_casts
from .taint import _assignments
from .textutil import (
    _class_ranges, _resolve_string_expr, strip_comments,
    string_literal,
)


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
    def unique(table):
        return {k: next(iter(v)) for k, v in table.items() if len(v) == 1}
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
