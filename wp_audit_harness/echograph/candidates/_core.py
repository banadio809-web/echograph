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

from ..events import StageTimer
from ..models import normalize_plugin_slug

from policies.constants import OPTION_SINKS
from policies.constants import CANDIDATES_SANITIZERS as SANITIZERS
from .textutil import (
    _array_value, _class_ranges, _resolve_string_expr, _split_top,
    _strip_comment_repl, extract_entrypoints, extract_functions,
    line_of, match_delim, parse_callback, split_args,
    string_literal, strip_comments,
)
from .taint import (
    TERMINATOR_RE, _assignments, _source_of, _strip_outer_parens,
    classify_name_control, compute_taint,
)
from .guards import (
    GUARD_NAME_RE, _LOW_ROLES, _capability_detail, _dedupe_guards,
    _else_block, _guard_dominates, _guard_helper_guards,
    _if_blocks, _implies_false, _implies_true, _permission_guards,
    _resolve_bodies, guards_before,
)
from .proofs import (
    _CREDENTIAL_RE, _FRONTEND_HOOKS, _LOW_CAPS_157, _MENU_CALLBACK_INDEX,
    _MENU_CAP_INDEX,
    _atom_variants, _body_guard_guarantee, _cache_return_proven,
    _call_bindings, _call_span, _class_descendants,
    _dead_offset, _die_short_circuit, _enclosing_apply_filters,
    _enclosing_conds, _expr_truth, _is_error_return,
    _known_truth, _nested_function_spans, _nonce_action_detail,
    _norm_expr, _parse_call_expr, _property_class_from_functions,
    _return_exprs, _strip_casts, _unconditional_before,
)
from .filters import (
    _FILTER_REGISTRY_CACHE, _callback_return_values,
    _class_ancestors, _class_hierarchy, _filter_callback_literals,
    _filter_override_true, _filter_registrations,
    _filter_registry_for_texts, _matching_filters,
    _normalize_callback_ref, _patterns_can_match,
    _property_class_hints, _strip_apply_filter_tags, _tag_pattern,
)
from .tokens import (
    _expr_nonempty_proof, _last_assignment, _nonempty_when_false,
    _nonempty_when_true, _predicate_exprs, _provided_token,
    _secret_nonempty_proof, _secret_token,
    _token_guard_from_component, _token_guards_before,
    _token_guards_from_predicate, _token_guards_in_body,
    _unwrap_token_expr,
)
from .mint import (
    _MINT_SITE_CACHE, _NONCE_MINT_PATTERNS, _call_args_at,
    _classify_closure_hook_site, _classify_factory_sites,
    _classify_mint_function, _classify_registration,
    _classify_template_mint, _combine_mint_results,
    _is_core_nonce_action, _mint_domain_excludes,
    _mint_sites_by_file, _nonce_exposure, _param_literal_domain,
    _registration_index, _site_above_low_caps,
    CORE_NONCE_ACTIONS, CORE_NONCE_PREFIXES,
)
from .registration import (
    _CALL_SITE_CACHE, _ENCLOSING_INDEX_CACHE, _REG_ADMIN_CAPS,
    _REG_DEPTH_TOKEN_RE, _REG_NON_GATE_CONSTS, _REG_TERMINATOR_RE,
    _call_site_cache, _functions_by_file, _reg_block_terminates,
    _reg_call_sites, _reg_call_sites_uncached, _reg_constant_caps,
    _reg_depth, _reg_direct_caps, _reg_enclosing,
    _reg_expr_implied_caps, _reg_expr_never_true,
    _reg_function_entry_guards, _reg_gates_at_site,
    _reg_negated_implied_caps, _reg_split_bool,
    _reg_user_is_current, _registration_guards,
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



















if __name__ == "__main__":
    raise SystemExit(main())
