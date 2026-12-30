"""GENERATED constants from the JSON policy plane. Do not edit by hand.

Regenerate: python scripts/generate_policy_constants.py
Source of truth: policies/echograph/pattern_policies.json and
policies/echograph/taint_lattice.json (schema-validated at load by
policies.loader). Regex compilation happens here; the pattern strings
themselves live only in JSON.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_POLICIES: dict[str, dict[str, Any]] | None = None
_PATTERN: dict[str, Any] | None = None
_LATTICE: dict[str, Any] | None = None


def _load():
    global _POLICIES, _PATTERN, _LATTICE
    if _POLICIES is None:
        from policies.loader import load_echograph_policies
        _POLICIES = load_echograph_policies()
        _PATTERN = _POLICIES["pattern_policies"]
        _LATTICE = _POLICIES["taint_lattice"]
    return _PATTERN, _LATTICE


def _rx(pattern, flags=re.IGNORECASE):
    return re.compile(pattern, flags)


def _build():
    pat, lat = _load()
    out = {}
    out["SERVER_LOW_SOURCES"] = frozenset(pat["sources"]["server_low"])
    out["CLIENT_LOW_SOURCES"] = frozenset(pat["sources"]["client_low"])
    out["NON_AUTH_GATE_FUNCTIONS"] = frozenset(pat["sources"]["non_auth_gate_functions"])
    out["IDOR_CLASSES"] = frozenset(pat["sources"]["idor_classes"])
    out["SANITIZERS_BY_CLASS"] = {k: (_rx(v["pattern"]), v.get("evidence", "")) for k, v in pat["sanitizers_by_class"]["gates"].items()}
    out["SANITIZER_EVIDENCE"] = pat["sanitizer_evidence"]
    out["ENHANCED_SANITIZERS_BY_CLASS"] = pat["enhanced_sanitizers_by_class"]
    out["CPG_ANALYZER_SINK_PATTERNS"] = {k: _rx(v) for k, v in pat["sinks_by_class"]["cpg_analyzer"].items()}
    out["CPG_ANALYZER_SANITIZERS"] = {k: _rx(v["pattern"]) for k, v in pat["sanitizers_by_class"]["cpg_analyzer"].items()}
    out["CPG_SCANNER_SINKS"] = {k: [_rx(p) for p in v] for k, v in pat["sinks_by_class"]["cpg_scanner"].items()}
    out["CPG_SCANNER_SANITIZER_RE"] = _rx(pat["cpg_scanner_sanitizer_pattern"])
    out["CPG_SCANNER_SANITIZER_BY_CLASS"] = {k: _rx(v["pattern"]) for k, v in pat["sanitizers_by_class"]["cpg_scanner"].items()}
    out["CPG_SCANNER_SINK_PREFILTER_RE"] = _rx(pat["sink_prefilter_pattern"])
    out["OPTION_SINKS"] = tuple(pat["option_sinks"])
    out["CANDIDATES_SANITIZERS"] = tuple(pat["sanitizer_names"]["candidates"])
    out["TRIAGE_SANITIZERS"] = tuple(pat["sanitizer_names"]["triage"])
    out["SUMMARIES_SINK_PATTERNS"] = [(e["kind"], _rx(e["pattern"])) for e in pat["summaries_sinks"]]
    out["SUMMARIES_SANITIZER_RE"] = _rx(pat["summaries_sanitizer_pattern"])
    out["SUMMARIES_GUARD_PATTERNS"] = [(k[len("summary_"):], _rx(v)) for k, v in pat["guard_patterns"].items() if k.startswith("summary_")]
    out["TRIAGE_NONCE_MINT_RE"] = _rx(pat["guard_patterns"]["triage_nonce_mint"])
    out["TRIAGE_NONCE_VERIFY_RE"] = _rx(pat["guard_patterns"]["triage_nonce_verify"])
    out["VARIANT_GUARD_PATTERNS"] = tuple((k[len("variant_"):], _rx(v)) for k, v in pat["guard_patterns"].items() if k.startswith("variant_"))
    out["PRIVESC_SINKS_RE"] = _rx(pat["privilege_sink_pattern"])
    bits = {k: int(v) for k, v in lat["mask_bits"].items()}
    def mask_of(names):
        m = 0
        for n in names: m |= bits.get(n, 0)
        return m
    out["MASK_BITS"] = bits
    out["SANITIZER_STRIPS"] = {k: mask_of(v) for k, v in lat["sanitizer_strips"].items()}
    out["SINK_MASKS"] = {k: mask_of(v) for k, v in lat["sink_masks"].items()}
    out["SOURCE_EXPRS"] = tuple(lat["source_expressions"])
    return out


_CACHE: dict[str, Any] | None = None


def _c():
    global _CACHE
    if _CACHE is None:
        _CACHE = _build()
    return _CACHE


def __getattr__(name):
    cache = _c()
    if name in cache:
        return cache[name]
    raise AttributeError(name)
