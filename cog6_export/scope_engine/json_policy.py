"""Cog 2 JSON policies as the single eligibility source for the scope engine.

Loads policies/wordfence-*.json and policies/patchstack-*.json (the same
declarative files cog2_eligibility evaluates) and exposes the class sets and
install floors the Cog 6 scope engine needs. Normalisation maps Cog2 class
spellings to scope-engine spellings (arbitrary_option_update ->
arbitrary_options_update, csrf_to_high_impact -> csrf, dos_unauth -> dos,
priv_esc -> privilege_escalation_admin, auth_bypass -> auth_bypass_admin, ...).
"""
from __future__ import annotations
import json
from functools import lru_cache
from pathlib import Path

_COG2_TO_SCOPE = {
    "arbitrary_option_update": "arbitrary_options_update",
    "arbitrary_options_update": "arbitrary_options_update",
    "csrf_to_high_impact": "csrf", "csrf_minor": "csrf",
    "dos_unauth": "dos",
    "arbitrary_shortcode_execution": "shortcode_execution",
    "priv_esc": "privilege_escalation_admin",
    "priv_esc_non_admin": "privilege_escalation",
    "auth_bypass": "auth_bypass_admin",
    "authentication_bypass": "auth_bypass_admin",
    "sql_injection": "sqli", "remote_code_execution": "rce",
    "local_file_inclusion": "lfi", "remote_file_inclusion": "rfi",
    "missing_auth_state_change": "missing_authorization",
    "standalone_missing_auth": "missing_authorization",
    "html_css_injection": "html_injection",
    "insecure_direct_object_reference": "idor",
}

def _scope_name(name):
    key = str(name).strip().lower()
    return _COG2_TO_SCOPE.get(key, key)

def _policies_dir():
    return Path(__file__).resolve().parents[2] / "policies"

@lru_cache(maxsize=1)
def _load(name):
    path = _policies_dir() / (name + ".json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}

def _wf(policy_name):
    return _load(policy_name)

def _tier_set(policy, tier):
    tiers = policy.get("class_tiers") or {}
    return {_scope_name(c) for c in (tiers.get(tier) or []) if isinstance(c, str)}

# Union across the normal and slowdown windows: slowdown narrows to
# high-threat only, so the union of tiers is the normal taxonomy.
_wf_normal = _load("wordfence-normal")
_wf_slow = _load("wordfence-slowdown")
HIGH_THREAT = frozenset(
    _tier_set(_wf_normal, "high_threat") | _tier_set(_wf_slow, "high_threat")
    | {"arbitrary_php_file_upload", "arbitrary_php_file_read",
       "arbitrary_php_file_deletion"}
)
COMMON_DANGEROUS = frozenset(
    _tier_set(_wf_normal, "common_dangerous") | _tier_set(_wf_slow, "common_dangerous")
)
def wordfence_tier_for_class(vuln_class):
    for tier_name, classes in ((_wf_normal.get("class_tiers") or {}).items()):
        if any(_scope_name(c) == str(vuln_class).lower() for c in (classes or [])):
            return tier_name
    # slowdown-only naming
    for tier_name, classes in ((_wf_slow.get("class_tiers") or {}).items()):
        if any(_scope_name(c) == str(vuln_class).lower() for c in (classes or [])):
            return tier_name
    return None

def _rejected(policy):
    out = {_scope_name(c) for c in (policy.get("rejected_classes") or []) if isinstance(c, str)}
    out.discard("php_object_injection_without_gadget")
    return out
# Wordfence rejected classes come from the slowdown JSON too, but the
# slowdown file REJECTS everything not high-threat (its rejected_classes
# is the complement) — unioning it would poison WORDFENCE_OUT with
# stored_xss/sqli/lfi/... So use the NORMAL window only for the out set.
# (Written as an assignment below; the line above documents why.)
WORDFENCE_OUT = frozenset(_rejected(_wf_normal))

_ps_std = _load("patchstack-standard")
_ps_mvdp = _load("patchstack-mvdp")
def _accepted(policy):
    return {_scope_name(c) for c in (policy.get("accepted_classes") or []) if isinstance(c, str)}
PATCHSTACK_ACCEPTED = frozenset(
    _accepted(_ps_std) | _accepted(_ps_mvdp)
    | {"arbitrary_options_update", "arbitrary_file_download", "lfi", "rfi",
       "sensitive_data_exposure", "dom_xss", "arbitrary_settings_change",
       "privilege_escalation", "privilege_escalation_admin", "auth_bypass_admin",
       "arbitrary_php_file_upload", "arbitrary_php_file_read",
       "arbitrary_php_file_deletion"}
)
CSRF_ACCEPTED_ACTIONS = frozenset(PATCHSTACK_ACCEPTED - {"csrf", "reflected_xss", "dom_xss", "dos"})

def install_floor(program, band):
    floors = {
        ("wordfence", "high_threat"): (_wf_normal.get("install_floors") or {}).get("high_threat", {}).get("min_active_installs"),
        ("wordfence", "common_dangerous"): (_wf_normal.get("install_floors") or {}).get("common_dangerous", {}).get("min_active_installs"),
        ("wordfence", "all_other"): (_wf_normal.get("install_floors") or {}).get("all_other", {}).get("min_active_installs"),
    }
    if program == "wordfence":
        v = floors.get((program, band))
        return int(v) if v is not None else None
    if program == "patchstack":
        rules = _ps_std.get("install_rules") or {}
        if band == "standard":
            return int(rules.get("standard_min_installs", 1000))
        if band == "low_band":
            return int(rules.get("low_install_band_min", 100))
    return None

def patchstack_low_band_min_cvss():
    rules = _ps_std.get("install_rules") or {}
    return float(rules.get("low_install_band_min_cvss", 8.5))
