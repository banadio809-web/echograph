"""Registered sink rules for the echograph candidates package.

Each rule is a pure function (body, file, text, body_offset, ctx) ->
list[finding] where ctx carries taint/functions/symbols/class_hint/
filter_registry/hierarchy/context. analyze_body (in _core) is the
dispatcher: it computes taint + source presence once, then runs
every registered rule in order and concatenates findings.

First family (S5 step 9a): option sinks -- the former monolith
analyze_body body, moved verbatim. Later families (nonce-mint,
REST permission) register here one at a time with goldens.
"""
from __future__ import annotations

import re
from typing import Any

from .guards import _dedupe_guards, _guard_helper_guards, guards_before
from .taint import (
    INPUT_RE, REST_SOURCE_RE, SOURCE_RE, _source_of,
    classify_name_control, compute_taint,
)
from .textutil import line_of, match_delim, split_args
from policies.constants import OPTION_SINKS
from policies.constants import CANDIDATES_SANITIZERS as SANITIZERS


def option_sink_rule(body, file, text, body_offset, ctx):
    """Option-sink findings in one handler/helper body (verbatim)."""
    tainted = ctx["tainted"]
    functions = ctx.get("functions")
    symbols = ctx.get("symbols")
    class_hint = ctx.get("class_hint")
    filter_registry = ctx.get("filter_registry")
    hierarchy = ctx.get("hierarchy")
    context = ctx.get("context")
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
        from .registry import _resolve_option_name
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


RULES = [option_sink_rule]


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
    """Dispatcher over registered sink rules (candidates/rules.py).

    Computes taint + source presence once, then runs each rule in
    RULES order. The option-sink rule is the former monolith body,
    moved verbatim; findings shape and order are unchanged.
    """
    from .rules import RULES
    tainted = compute_taint(body, initial_taint)
    has_source = bool(SOURCE_RE.search(body)
                      or REST_SOURCE_RE.search(body)
                      or INPUT_RE.search(body) or initial_taint)
    if not has_source:
        return []
    ctx = {
        "tainted": tainted,
        "initial_taint": initial_taint,
        "functions": functions,
        "symbols": symbols,
        "class_hint": class_hint,
        "filter_registry": filter_registry,
        "hierarchy": hierarchy,
        "context": context,
    }
    findings: list[dict] = []
    for rule in RULES:
        findings.extend(rule(body, file, text, body_offset, ctx))
    return findings
