"""Patchstack Bug Bounty Program scope policy evaluator.

Encodes the program eligibility rules from the Patchstack BBP rules document
(sections 3, 4, 12, 13, 14) so EchoGraph can decide whether a technically
confirmed vulnerability is reportable, and compute the XP multiplier.

This module is pure: callers pass a mapping describing the candidate/closure
result and get a decision dict with `eligible`, `reasons`, `rule_refs` and
`status`.
"""

from __future__ import annotations

from typing import Any, Mapping

# Accepted security classes (Patchstack 3.9). Keys are normalized lowercase.
ACCEPTED_CLASSES = {
    "sql_injection",
    "xss",
    "stored_xss",
    "reflected_xss",
    "arbitrary_file_upload",
    "arbitrary_file_deletion",
    "arbitrary_file_download",
    "rce",
    "remote_code_execution",
    "arbitrary_code_execution",
    "shortcode_execution",
    "php_object_injection",
    "settings_change",
    "privilege_escalation",
    "lfi",
    "local_file_inclusion",
    "rfi",
    "remote_file_inclusion",
    "broken_access_control",
    "idor",
    "csrf",
    "dos",
    "denial_of_service",
}

ALLOWED_ACTORS = {"anonymous", "unauthenticated", "unauth", "subscriber", "customer"}
MVDP_EXTRA_ACTORS = {"contributor"}

CSRF_ALLOWED_IMPACTS = {
    "file_upload",
    "arbitrary_file_upload",
    "file_deletion",
    "arbitrary_file_deletion",
    "privilege_escalation",
    "priv_esc",
    "rce",
    "remote_code_execution",
    "wider_compromise",
    "settings_wider_compromise",
}

# XP multipliers (rule 14.1)
XP_MULTIPLIERS = {
    "rce": 3.0,
    "remote_code_execution": 3.0,
    "arbitrary_file_upload": 3.0,
    "arbitrary_file_deletion": 3.0,
    "privilege_escalation_to_admin": 3.0,
    "arbitrary_code_execution": 3.0,
    "sql_injection": 2.0,
    "insecure_deserialization": 2.0,
    "arbitrary_file_download": 1.5,
    "privilege_escalation": 1.5,
    "php_object_injection": 1.0,
    "lfi": 1.0,
    "local_file_inclusion": 1.0,
    "csrf": 0.25,
    "race_condition": 0.2,
}


def _norm_class(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_").replace("-", "_")


def _truthy(mapping: Mapping[str, Any], *names: str) -> bool:
    for name in names:
        if name in mapping and mapping[name]:
            return True
    return False


def _actor_set(actor: str, is_mvdp: bool) -> set[str]:
    allowed = set(ALLOWED_ACTORS)
    if is_mvdp:
        allowed |= MVDP_EXTRA_ACTORS
    return allowed


def evaluate_scope(candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate Patchstack Bug Bounty scope eligibility for one finding.

    Important fields understood by this evaluator:
      vuln_class, actor, active_installs, cvss, is_mvdp,
      is_latest_version, component_public, updated_within_3_years,
      tested_on_latest_wp, config_required, permissions_ui_grant,
      custom_role, custom_role_equivalent,
      csrf_impact, csrf_multi_step, admin_notice_only,
      xss_requires_interaction, stored_xss,
      lfi_full_path_control, lfi_full_extension_control,
      file_controls_path_and_extension, legacy_extension_only,
      windows_specific, twofa_credentials_required,
      missing_rate_limit, account_creation_role,
      non_guessable_identifier, ac_high, mvdp_ac_high_realistic,
      minor_impact_subscriber_plus, unauth_low_single_metric,
      reorder_cache_cron, blind_ssrf, csv_injection,
      captcha_ip_main_function, race_condition_below_7_1,
      dos_total_site_impact, ai_token_exhaustion,
      disclosure_private_content, enumeration_low,
      api_key_leak_only, html_only_injection, css_injection,
      open_redirect, full_path_disclosure
    """
    reasons: list[dict[str, str]] = []
    rule_refs: list[str] = []

    def out(code: str, rule: str, detail: str) -> None:
        reasons.append({"code": code, "rule": rule, "detail": detail})
        if rule not in rule_refs:
            rule_refs.append(rule)

    vuln = _norm_class(candidate.get("vuln_class"))
    actor = str(candidate.get("actor") or "anonymous").strip().lower()
    is_mvdp = bool(candidate.get("is_mvdp"))

    # --- Component eligibility (3.5, 3.6, 3.7, 3.8) ---
    installs = int(candidate.get("active_installs") or 0)
    cvss = float(candidate.get("cvss") or 0.0)
    if not is_mvdp:
        if installs < 100:
            out("installs_below_100", "3.5", f"component has {installs} active installs")
        elif installs < 1000 and cvss < 8.5:
            out("installs_100_999_cvss_below_8_5", "3.5",
                f"{installs} installs requires CVSS >= 8.5 (got {cvss})")

    if candidate.get("is_latest_version") is False:
        out("not_latest_version", "3.6", "only latest public stable version is eligible")
    if candidate.get("component_public") is False:
        out("not_public_component", "3.6", "component is not publicly distributed")
    if candidate.get("updated_within_3_years") is False:
        out("stale_component", "3.6", "component not updated within 3 years")
    if candidate.get("tested_on_latest_wp") is False:
        out("old_wordpress", "3.6", "must reproduce on latest stable WordPress")

    if candidate.get("custom_role") and not candidate.get("custom_role_equivalent"):
        out("custom_role", "3.8", "custom roles not accepted")
    allowed = _actor_set(actor, is_mvdp)
    if actor not in allowed:
        out("actor_not_allowed", "3.7/3.9", f"actor {actor!r} is not eligible")
    if actor in {"administrator", "editor", "author", "shop_manager", "superadmin"}:
        out("privileged_actor", "3.7", f"actor {actor!r} cannot submit")

    # --- Configuration and expected functionality (4.1) ---
    if _truthy(candidate, "config_required", "non_default_config"):
        out("config_required", "4.1", "requires non-default admin configuration")
    if _truthy(candidate, "permissions_ui_grant"):
        out("permissions_ui_grant", "4.1", "requires admin-granted permission")

    # --- Accepted vulnerability classes (3.9) ---
    if vuln not in ACCEPTED_CLASSES and not is_mvdp:
        out("class_not_accepted", "3.9", f"vulnerability class {vuln!r} is not accepted")

    # --- Explicit out-of-scope list ---
    if _truthy(candidate, "open_redirect") or vuln in {"open_redirect"}:
        out("open_redirect", "4.9", "open redirect is inherently out of scope")
    if _truthy(candidate, "full_path_disclosure"):
        out("full_path_disclosure", "4.4", "full path disclosure excluded")
    if _truthy(candidate, "html_only_injection"):
        out("html_only_injection", "4.5", "HTML-only injection without JS execution")
    if _truthy(candidate, "css_injection"):
        out("css_injection", "4.5", "CSS injection excluded")
    if _truthy(candidate, "blind_ssrf"):
        out("blind_ssrf", "4.10", "blind SSRF requires demonstrated concrete impact")
    if _truthy(candidate, "csv_injection"):
        out("csv_injection", "4.3", "CSV injection excluded")
    if _truthy(candidate, "ai_token_exhaustion"):
        out("ai_token_exhaustion", "4.10", "AI feature token exhaustion excluded")
    if _truthy(candidate, "reorder_cache_cron"):
        out("reorder_cache_cron", "4.2", "reordering/cache clearing/cron triggers excluded")
    if _truthy(candidate, "non_guessable_identifier"):
        out("non_guessable_identifier", "4.2", "requires unrealistic identifier")
    if _truthy(candidate, "disclosure_private_content"):
        out("private_content_disclosure", "4.4", "private/draft content disclosure excluded")
    if _truthy(candidate, "enumeration_low"):
        out("low_enumeration", "4.4", "low-impact enumeration excluded")
    if _truthy(candidate, "api_key_leak_only"):
        out("api_key_leak_only", "4.4", "API key leakage without significant impact")
    if _truthy(candidate, "minor_impact_subscriber_plus"):
        out("minor_impact_subscriber_plus", "4.2", "minor impact with subscriber+ privileges")
    if _truthy(candidate, "unauth_low_single_metric"):
        out("unauth_low_single_metric", "4.2", "unauth single Low impact metric")
    if _truthy(candidate, "twofa_credentials_required"):
        out("2fa_credentials", "4.6", "2FA bypass requiring valid credentials")
    if _truthy(candidate, "missing_rate_limit"):
        out("missing_rate_limit", "4.6", "missing brute-force/rate limiting excluded")
    if candidate.get("account_creation_role") in {"subscriber", "customer", "contributor"}:
        out("account_creation_role", "4.6", "low-privilege registration excluded")
    if candidate.get("arbitrary_user_registration") and actor not in {"anonymous", "unauth"}:
        out("user_registration", "4.6", "arbitrary registration must lead to Contributor+")

    if _truthy(candidate, "legacy_extension_only"):
        out("legacy_extension_only", "4.8", "legacy extension upload excluded")
    if _truthy(candidate, "windows_specific"):
        out("windows_specific", "4.8", "Windows-specific bypass excluded")
    if _truthy(candidate, "xss_requires_interaction"):
        out("xss_requires_interaction", "4.5", "XSS requiring click/hover/key excluded")
    if _truthy(candidate, "stored_xss") and actor not in {"anonymous", "unauthenticated", "subscriber", "customer"}:
        out("stored_xss_contributor_plus", "4.5", "Contributor+ stored XSS excluded")
    if _truthy(candidate, "ac_high") and not (is_mvdp and candidate.get("mvdp_ac_high_realistic")):
        out("ac_high", "4.2", "AC:H rejected unless mVDP realistic")
    if _truthy(candidate, "race_condition_below_7_1"):
        out("race_condition_low", "4.10", "race conditions below CVSS 7.1 excluded")
    if _truthy(candidate, "dos_total_site_impact") is False and vuln in {"dos", "denial_of_service"}:
        out("dos_not_total_site", "4.10", "DoS must crash/deface whole site on any env")
    if candidate.get("captcha_ip_main_function") is False and (
        _truthy(candidate, "captcha_bypass") or _truthy(candidate, "ip_spoofing")
    ):
        out("captcha_ip_bypass", "4.3", "CAPTCHA/IP spoofing only if main plugin function")

    # --- LFI / file operation specifics (3.9, 4.8) ---
    if vuln in {"lfi", "local_file_inclusion", "rfi", "remote_file_inclusion"}:
        if candidate.get("lfi_full_path_control") is False or candidate.get("lfi_full_extension_control") is False:
            out("lfi_not_full_control", "4.8", "LFI requires full path and extension control")
    if vuln in {"arbitrary_file_upload", "arbitrary_file_deletion", "arbitrary_file_download"}:
        if candidate.get("file_controls_path_and_extension") is False:
            out("file_not_full_control", "3.9", "file operation requires full path+extension control")

    # --- Shortcode restrictions (4.1, 3.9) ---
    if vuln == "shortcode_execution" and actor not in {"anonymous", "unauthenticated", "subscriber", "customer"}:
        out("shortcode_contributor_plus", "4.1", "shortcode execution needs Contributor+")

    # --- CSRF impact gate (4.7) ---
    if vuln == "csrf":
        impact = _norm_class(candidate.get("csrf_impact"))
        if _truthy(candidate, "csrf_multi_step"):
            out("csrf_multi_step", "4.7", "multi-step CSRF excluded")
        if _truthy(candidate, "admin_notice_only"):
            out("csrf_admin_notice_only", "4.7", "admin notice dismissal excluded")
        if impact not in CSRF_ALLOWED_IMPACTS:
            out("csrf_impact", "4.7",
                "CSRF must lead to file upload/delete, priv esc, RCE, or wider compromise")

    # --- Broken access control / IDOR significance ---
    if vuln in {"broken_access_control", "idor"} and candidate.get("significant_security_impact") is False:
        out("bac_low_impact", "3.9", "BAC/IDOR needs significant security impact")

    # --- XSS must execute immediately on page open ---
    if vuln in {"xss", "stored_xss", "reflected_xss"} and _truthy(candidate, "xss_requires_interaction"):
        out("xss_requires_interaction", "4.5", "XSS must run when page opens")

    eligible = not reasons
    return {
        "schema_version": "1.0.0",
        "record_type": "patchstack_scope_decision",
        "program": "patchstack",
        "eligible": eligible,
        "status": "in_scope" if eligible else "out_of_scope",
        "vuln_class": vuln,
        "actor": actor,
        "active_installs": installs,
        "cvss": cvss,
        "is_mvdp": is_mvdp,
        "reasons": reasons,
        "rule_refs": rule_refs,
    }


def patchstack_xp(cvss: float, active_installs: int, actor: str,
                  vuln_class: str, *, ui_required: bool = False,
                  ac_high: bool = False, pop_chain_missing: bool = False) -> dict[str, Any]:
    """Compute Patchstack XP multiplier per rules 12-14 (WordPress reports)."""
    installed = int(active_installs)
    if installed >= 5_000_000:
        install_mult = 10.0
    elif installed >= 3_200_000:
        install_mult = 9.0
    elif installed >= 1_600_000:
        install_mult = 8.0
    elif installed >= 800_000:
        install_mult = 7.0
    elif installed >= 400_000:
        install_mult = 6.0
    elif installed >= 200_000:
        install_mult = 5.0
    elif installed >= 100_000:
        install_mult = 4.0
    elif installed >= 50_000:
        install_mult = 3.0
    elif installed >= 25_000:
        install_mult = 2.0
    elif installed >= 10_000:
        install_mult = 1.0
    elif installed >= 5_000:
        install_mult = 0.75
    elif installed >= 1_000:
        install_mult = 0.5
    else:
        install_mult = 0.25  # mVDP only

    actor_l = str(actor or "anonymous").lower()
    if actor_l in {"anonymous", "unauthenticated", "unauth"}:
        priv_mult = 2.0
    elif actor_l in {"subscriber", "customer"}:
        priv_mult = 1.0
    elif actor_l == "contributor":
        priv_mult = 0.75
    else:
        priv_mult = 0.0

    vuln = _norm_class(vuln_class)
    type_mult = XP_MULTIPLIERS.get(vuln, 1.0)

    penalty = 1.0
    conditions = 0
    if ui_required:
        conditions += 1
    if ac_high:
        conditions += 1
    if pop_chain_missing:
        conditions += 1
    if conditions >= 1:
        penalty = 0.5
    if conditions >= 2:
        penalty = 0.25

    xp = cvss * install_mult * priv_mult * type_mult * penalty
    return {
        "schema_version": "1.0.0",
        "record_type": "patchstack_xp",
        "program": "patchstack",
        "xp": round(xp, 3),
        "inputs": {
            "cvss": cvss, "active_installs": installed, "actor": actor_l,
            "vuln_class": vuln, "install_multiplier": install_mult,
            "privilege_multiplier": priv_mult, "type_multiplier": type_mult,
            "penalty": penalty,
        },
    }
