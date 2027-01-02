"""GENERATED constants from the JSON policy plane. Do not edit by hand.

Regenerate: python scripts/generate_policy_constants.py
Source of truth: policies/echograph/pattern_policies.json and
policies/echograph/taint_lattice.json (schema-validated at load by
policies.loader). Regex compilation happens here; the pattern strings
themselves live only in JSON.
"""

from __future__ import annotations

import re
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
    out["SANITIZERS_BY_CLASS"] = {
        k: (_rx(v["pattern"]), v.get("evidence", ""))
        for k, v in pat["sanitizers_by_class"]["gates"].items()
    }
    out["SANITIZER_EVIDENCE"] = pat["sanitizer_evidence"]
    out["ENHANCED_SANITIZERS_BY_CLASS"] = pat["enhanced_sanitizers_by_class"]
    out["CPG_ANALYZER_SINK_PATTERNS"] = {k: _rx(v) for k, v in pat["sinks_by_class"]["cpg_analyzer"].items()}
    out["CPG_ANALYZER_SANITIZERS"] = {
        k: _rx(v["pattern"])
        for k, v in pat["sanitizers_by_class"]["cpg_analyzer"].items()
    }
    out["CPG_SCANNER_SINKS"] = {k: [_rx(p) for p in v] for k, v in pat["sinks_by_class"]["cpg_scanner"].items()}
    out["CPG_SCANNER_SANITIZER_RE"] = _rx(pat["cpg_scanner_sanitizer_pattern"])
    out["CPG_SCANNER_SANITIZER_BY_CLASS"] = {
        k: _rx(v["pattern"])
        for k, v in pat["sanitizers_by_class"]["cpg_scanner"].items()
    }
    out["CPG_SCANNER_SINK_PREFILTER_RE"] = _rx(pat["sink_prefilter_pattern"])
    out["OPTION_SINKS"] = tuple(pat["option_sinks"])
    out["CANDIDATES_SANITIZERS"] = tuple(pat["sanitizer_names"]["candidates"])
    out["TRIAGE_SANITIZERS"] = tuple(pat["sanitizer_names"]["triage"])
    out["SUMMARIES_SINK_PATTERNS"] = [(e["kind"], _rx(e["pattern"])) for e in pat["summaries_sinks"]]
    out["SUMMARIES_SANITIZER_RE"] = _rx(pat["summaries_sanitizer_pattern"])
    out["SUMMARIES_GUARD_PATTERNS"] = [
        (k[len("summary_"):], _rx(v))
        for k, v in pat["guard_patterns"].items()
        if k.startswith("summary_")
    ]
    out["TRIAGE_NONCE_MINT_RE"] = _rx(pat["guard_patterns"]["triage_nonce_mint"])
    out["TRIAGE_NONCE_VERIFY_RE"] = _rx(pat["guard_patterns"]["triage_nonce_verify"])
    out["VARIANT_GUARD_PATTERNS"] = tuple(
        (k[len("variant_"):], _rx(v))
        for k, v in pat["guard_patterns"].items()
        if k.startswith("variant_")
    )
    out["PRIVESC_SINKS_RE"] = _rx(pat["privilege_sink_pattern"])
    bits = {k: int(v) for k, v in lat["mask_bits"].items()}
    def mask_of(names):
        m = 0
        for n in names:
            m |= bits.get(n, 0)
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

# ---------------------------------------------------------------------------
# S1: single Cog2 -> scope vuln-class alias table (canonical home).
# Hand-owned here beside the generated sanitizer table because it is a
# review-owned policy judgement, not a generated pattern. Duplicate keys
# are impossible by construction in the test below (source-level AST scan).
# Pinned, human-reviewed choices (the old scope_routing.py duplicates at
# :41/:47 silently lost to :53/:57 under Python last-key-wins):
#   priv_esc    -> privilege_escalation_admin  (was also: privilege_escalation)
#   auth_bypass -> auth_bypass_admin           (was also: auth_bypass)
# A reviewer changing either pin must update
# tests/test_evaluate_scope_gate.py::PINNED_ALIASES in the same commit.
# ---------------------------------------------------------------------------
COG2_TO_SCOPE_ALIASES: dict[str, str] = {
    "sql_injection": "sqli",
    "cross_site_scripting_reflected": "reflected_xss",
    "cross_site_scripting_stored": "stored_xss",
    "cross_site_scripting_dom": "dom_xss",
    "cross_site_request_forgery": "csrf",
    "insecure_direct_object_reference": "idor",
    "remote_code_execution": "rce",
    "authentication_bypass_to_admin": "auth_bypass_admin",
    "auth_bypass": "auth_bypass_admin",
    "privilege_escalation_to_admin": "privilege_escalation_admin",
    "priv_esc": "privilege_escalation_admin",
    "arbitrary_file_uploads": "arbitrary_file_upload",
    "auth_session": "auth_bypass_admin",
    "authentication_bypass": "auth_bypass_admin",
    "php_object_injection": "php_object_injection",
    "server_side_request_forgery": "ssrf",
    "local_file_inclusion": "lfi",
    "remote_file_inclusion": "rfi",
    "template_injection": "ssti",
    "ssti": "ssti",
    "path_traversal": "path_traversal",
    "xxe": "xxe",
    "deserialization": "deserialization",
    "open_redirect": "open_redirect",
    "race_condition": "race_condition",
    "csv_injection": "csv_injection",
    "weak_crypto": "weak_crypto",
    "phar_deserialization": "phar_deserialization",
    "arbitrary_option_update": "arbitrary_options_update",
    "csrf_to_high_impact": "csrf",
    "csrf_minor": "csrf",
    "dos_unauth": "dos",
    "denial_of_service": "dos",
    "arbitrary_shortcode_execution": "shortcode_execution",
    "priv_esc_non_admin": "privilege_escalation",
    "authentication_bypass_non_admin": "auth_bypass",
    "missing_auth_state_change": "missing_authorization",
    "standalone_missing_auth": "missing_authorization",
    "html_css_injection": "html_injection",
    "file_upload": "arbitrary_file_upload",
    "arbitrary_options_update": "arbitrary_options_update",
    "privilege_escalation": "privilege_escalation_admin",
    "privilege_escalation_admin": "privilege_escalation_admin",
    "auth_bypass_admin": "auth_bypass_admin",
    "poi": "php_object_injection",
    "xss_stored": "stored_xss",
    "xss_reflected": "reflected_xss",
    "info_disclosure": "info_disclosure",
    "directory_traversal": "directory_traversal",
    "path_traversal_limited": "path_traversal_limited",
    "arbitrary_content_deletion": "arbitrary_content_deletion",
    "limited_file_upload": "limited_file_upload",
    "sensitive_data_exposure": "sensitive_data_exposure",
    "broken_access_control": "broken_access_control",
    "enumeration": "enumeration",
    "private_content_disclosure": "private_content_disclosure",
    "attachment_idor": "attachment_idor",
    "contributor_stored_xss": "contributor_stored_xss",
    "cache_clearing": "cache_clearing",
    "cache_clear": "cache_clearing",
    "cache_purge": "cache_clearing",
    "admin_notice_dismissal": "admin_notice_dismissal",
    "notice_dismissal": "admin_notice_dismissal",
    "formula_injection": "csv_injection",
    "click_required_xss": "click_required_xss",
    "svg_upload_xss": "svg_upload_xss",
    "svg_xss": "svg_upload_xss",
    "blind_ssrf": "blind_ssrf",
    "minor_subscriber_write": "minor_subscriber_write",
    "html_injection": "html_injection",
    "css_injection": "html_injection",
    "full_path_disclosure": "full_path_disclosure",
    "fpd": "full_path_disclosure",
    "arbitrary_file_delete": "arbitrary_file_deletion",
    "arbitrary_plugin_installation": "arbitrary_plugin_installation",
    "constrained_lfi": "constrained_lfi",
    "arbitrary_registration": "arbitrary_registration",
    "low_priv_account_creation": "low_priv_account_creation",
    "business_logic": "business_logic_pricing",
    "business_logic_pricing": "business_logic_pricing",
    "pricing_logic": "business_logic_pricing",
    "missing_authorization": "missing_authorization",
    "shortcode_execution": "shortcode_execution",
    "arbitrary_settings_change": "arbitrary_settings_change",
    "arbitrary_file_upload": "arbitrary_file_upload",
    "arbitrary_file_read": "arbitrary_file_read",
    "arbitrary_file_deletion": "arbitrary_file_deletion",
    "stored_xss": "stored_xss",
    "reflected_xss": "reflected_xss",
    "dom_xss": "dom_xss",
    "csrf": "csrf",
    "ssrf": "ssrf",
    "idor": "idor",
    "sqli": "sqli",
    "rce": "rce",
    "lfi": "lfi",
    "rfi": "rfi",
    "dos": "dos",
}


def cog2_to_scope_class(raw):
    """Normalize one raw Cog2/finding class spelling to its scope class."""
    key = str(raw or "").strip().lower().replace(" ", "_").replace("-", "_")
    return COG2_TO_SCOPE_ALIASES.get(key, key or "unknown")
