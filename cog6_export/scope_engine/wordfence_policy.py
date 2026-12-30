"""Wordfence Bug Bounty Program scope policy evaluator.

Encodes the Wordfence program scope rules (High Threat / Common & Dangerous /
remaining in-scope classes, install thresholds, researcher tiers, out-of-scope
classes and Common False Positives) so EchoGraph can gate reportable findings.

Pure function `evaluate_wordfence(candidate)` returns a decision dict.
"""

from __future__ import annotations

from datetime import date
from typing import Any, Mapping

HIGH_THREAT_CLASSES = {
    "arbitrary_php_file_upload",
    "arbitrary_php_file_read",
    "arbitrary_php_file_deletion",
    "arbitrary_options_update",
    "remote_code_execution",
    "rce",
    "authentication_bypass_to_admin",
    "auth_bypass_to_admin",
    "privilege_escalation_to_admin",
    "priv_esc_to_admin",
}

COMMON_DANGEROUS_CLASSES = {
    "stored_xss",
    "stored_cross_site_scripting",
    "sql_injection",
    "sqli",
}

OUT_OF_SCOPE_CLASSES = {
    "reflected_xss",
    "reflected_cross_site_scripting",
    "csrf",
    "cross_site_request_forgery",
    "missing_authorization",
    "idor",
    "insecure_direct_object_reference",
    "arbitrary_shortcode_execution",
    "shortcode_execution",
    "dos",
    "denial_of_service",
    "limited_file_upload",
    "ssrf",
    "server_side_request_forgery",
    "open_redirect",
    "race_condition",
    "cache_poisoning",
    "business_logic",
    "api_key_exposure",
    "api_key_update",
    "api_key_read",
    "api_key_overwrite",
}

OOS_VENDORS = {"automattic", "facebook", "google", "siteground", "yoast"}


COMMON_FALSE_POSITIVE_FLAGS = (
    "theoretical",
    "username_enumeration",
    "missing_security_headers",
    "clickjacking",
    "full_path_disclosure",
    "coupon_code_exposure",
    "wishlist_update",
    "google_maps_api_key",
    "missing_rate_limit",
    "csv_injection",
    "css_injection",
    "html_injection",
    "self_xss",
    "reflected_xss_headers",
    "xss_via_svg",
    "uploaded_file_script",
    "double_extension",
    "safe_filetype_upload",
    "ip_spoofing",
    "captcha_bypass",
    "cors_issue",
    "tabnabbing",
    "toctou",
    "notice_dismissal",
    "csrf_unauth_form",
    "csrf_read_only",
    "missing_auth_valid_nonce",
    "high_level_xss_unfiltered_html",
    "intentional_admin_functionality",
    "user_registration_bypass",
    "unlimited_voting_liking",
    "two_factor_bypass",
    "missing_auth_no_impact",
    "eol_software",
    "wp_magic_quotes_disabled",
    "local_server_access",
    "unsafe_php_config",
    "secrets_plaintext_unexploitable",
    "public_upload_no_compromise",
    "vulnerable_dependency_not_exploitable",
    "wp_debug_exposure",
    "admin_misconfiguration",
    "outdated_browser",
)


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_").replace("-", "_")


def _truthy(candidate: Mapping[str, Any], *names: str) -> bool:
    for name in names:
        if candidate.get(name):
            return True
    return False


def _actor_is_low(actor: str) -> bool:
    return actor in {"anonymous", "unauthenticated", "unauth", "subscriber", "customer"}


def in_wordfence_slowdown(day: date | None = None) -> bool:
    """True during the Dec 15 - Jan 15 Wordfence slow-down window."""
    d = day or date.today()
    return (d.month == 12 and d.day >= 15) or (d.month == 1 and d.day <= 15)


def evaluate_wordfence(candidate: Mapping[str, Any], *, today: date | None = None) -> dict[str, Any]:
    """Evaluate Wordfence Bug Bounty Program eligibility for one finding.

    Recognized fields:
      vuln_class, actor, active_installs, cvss, researcher_tier,
      is_wp_org_listed, is_core, oos_asset, component_closed,
      external_service, temp_script, requires_admin_grant,
      business_logic, depends_on_external_service, other flags listed in
      COMMON_FALSE_POSITIVE_FLAGS.
    """
    reasons: list[dict[str, str]] = []
    rule_refs: list[str] = []

    def out(code: str, rule: str, detail: str) -> None:
        reasons.append({"code": code, "rule": rule, "detail": detail})
        if rule not in rule_refs:
            rule_refs.append(rule)

    vuln = _norm(candidate.get("vuln_class"))
    actor = _norm(candidate.get("actor") or "anonymous")
    installs = int(candidate.get("active_installs") or 0)
    cvss = float(candidate.get("cvss") or 0.0)
    tier = _norm(candidate.get("researcher_tier") or "standard")
    wp_org = bool(candidate.get("is_wp_org_listed"))

    # --- Assets & general exclusions ---
    if candidate.get("is_core"):
        out("wordpress_core", "Assets Out of Scope", "WordPress core is out of scope")
    if candidate.get("oos_asset"):
        out("out_of_scope_asset", "Assets Out of Scope", "excluded vendor/asset list")
    if candidate.get("component_closed"):
        out("component_closed", "Assets Out of Scope", "component is closed to downloads")
    vendor = _norm(candidate.get("vendor") or candidate.get("author"))
    if vendor in OOS_VENDORS:
        out("oos_vendor", "Assets Out of Scope", f"vendor {vendor} is explicitly out of scope")
    if candidate.get("external_service"):
        out("external_service", "Assets Out of Scope", "external service target is out of scope")
    if candidate.get("temp_script"):
        out("temporary_script", "Out of Scope", "one-time migration/install scripts excluded")
    if candidate.get("depends_on_external_service"):
        out("external_dependency", "Out of Scope", "depends on external service/payload")
    if _truthy(candidate, "requires_admin_grant"):
        out("admin_granted_access", "Out of Scope", "requires administrator to grant lower-role access")
    if candidate.get("private_content_access"):
        out("private_content_access", "Out of Scope", "private/draft/pending content access excluded")
    if _truthy(candidate, "basic_auth_exposure"):
        out("basic_auth_exposure", "Out of Scope", "Basic Auth exposure excluded")
    if _truthy(candidate, "excessive_brute_force"):
        out("excessive_brute_force", "Out of Scope", "excessive brute force required")
    if vuln in {"php_object_injection", "poi"} and not candidate.get("has_gadget"):
        out("poi_no_gadget", "Out of Scope", "PHP object injection without a usable gadget excluded")
    if _truthy(candidate, "is_premium") and installs < 1000:
        out("premium_below_1000", "Scope", "premium plugins/themes are out of scope below 1,000 installs")

    # --- Actor restrictions ---
    if actor in {"administrator", "editor", "shop_manager", "superadmin"}:
        out("privileged_actor", "Out of Scope", f"PR:H role {actor} is not eligible")
    elif actor in {"contributor", "author"}:
        out("mid_level_actor", "Out of Scope", f"mid-level role {actor} is not eligible")
    elif not _actor_is_low(actor):
        out("unsupported_actor", "Scope", f"unsupported actor {actor}")

    # --- Out-of-scope vulnerability classes ---
    if vuln in OUT_OF_SCOPE_CLASSES:
        out("class_out_of_scope", "Out of Scope", f"{vuln} is out of scope")
    if candidate.get("business_logic"):
        out("business_logic", "Out of Scope", "business logic flaws are out of scope")

    # --- Common false positives ---
    for flag in COMMON_FALSE_POSITIVE_FLAGS:
        if candidate.get(flag):
            out(f"common_fp:{flag}", "Common False Positives", flag)

    if cvss and cvss < 4.0 and not candidate.get("higher_impact"):
        out("low_cvss", "Common False Positives", "CVSS below 4.0 without higher impact")

    # --- Holiday slow-down (Dec 15 - Jan 15): high threat + 1,000+ installs only ---
    slowdown = in_wordfence_slowdown(today)
    if slowdown:
        if vuln not in HIGH_THREAT_CLASSES:
            out("slowdown_class", "Holiday Slow-Down",
                "only High Threat classes accepted Dec 15 - Jan 15")
        if installs < 1000:
            out("slowdown_installs", "Holiday Slow-Down",
                f"requires 1,000+ active installs during slow-down (got {installs})")
        if not _actor_is_low(actor):
            out("slowdown_actor", "Holiday Slow-Down",
                "must be unauthenticated or Subscriber/Customer")
    else:
        high_threat = vuln in HIGH_THREAT_CLASSES
        common = vuln in COMMON_DANGEROUS_CLASSES
        if high_threat:
            if not _actor_is_low(actor):
                out("high_threat_actor", "Scope/High Threat", "must be unauthenticated or Subscriber")
            if installs < 25:
                out("installs_below_25", "Scope/High Threat", f"{installs} installs < 25")
            elif installs < 1000 and not wp_org:
                out("not_wp_org_25_999", "Scope/High Threat", "25-999 installs must be WP.org listed")
        elif common:
            if not _actor_is_low(actor):
                out("common_actor", "Scope/Common and Dangerous", "must be unauthenticated or Subscriber")
            if installs < 500:
                out("installs_below_500", "Scope/Common and Dangerous", f"{installs} installs < 500")
            elif installs < 1000 and not wp_org:
                out("not_wp_org_500_999", "Scope/Common and Dangerous", "500-999 installs must be WP.org listed")
        else:
            if tier == "1337":
                threshold = 500
            elif tier == "resourceful":
                threshold = 10000
            else:
                threshold = 50000
            if installs < 1000 and not wp_org:
                out("not_wp_org_sub_1000", "Assets Out of Scope", "not WP.org and <1000 installs")
            if installs < threshold:
                out("installs_below_tier_threshold", "Scope/All Remaining",
                    f"{installs} installs below {tier} threshold {threshold}")

    return {
        "schema_version": "1.0.0",
        "record_type": "wordfence_scope_decision",
        "program": "wordfence",
        "eligible": not reasons,
        "status": "in_scope" if not reasons else "out_of_scope",
        "vuln_class": vuln,
        "actor": actor,
        "active_installs": installs,
        "cvss": cvss,
        "researcher_tier": tier,
        "holiday_slowdown": slowdown,
        "reasons": reasons,
        "rule_refs": rule_refs,
    }


PENDING_LIMITS = {
    "new": (15, 10),
    "standard": (10, 10),
    "resourceful": (25, 25),
    "1337": (50, 50),
}


def evaluate_wordfence_researcher(state: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate submission-time constraints for a Wordfence researcher.

    Recognized fields: researcher_tier, pending_total, pending_in_scope,
    false_positives_7d, false_positives_14d, false_positives_30d,
    false_positives_total, ai_hallucinated_30d, out_of_scope_7d,
    self_submission, already_submitted_elsewhere.
    """
    reasons: list[dict[str, str]] = []
    throttle_days = 0
    banned = False

    def block(code: str, detail: str) -> None:
        reasons.append({"code": code, "rule": "Program Rules", "detail": detail})

    tier = _norm(state.get("researcher_tier") or "standard")
    if state.get("self_submission"):
        block("self_submission", "developer/self-submission not eligible for bounty")
    if state.get("already_submitted_elsewhere"):
        block("not_exclusive", "Wordfence must be the only organization submitted to")
    if state.get("registered_authenticated", True) is False:
        block("not_authenticated", "must be a registered, authenticated researcher")
    if state.get("company_conducts_disclosure", True) is False:
        block("researcher_disclosure", "Wordfence must conduct the responsible disclosure")
    if state.get("sole_author", True) is False:
        block("not_sole_author", "researcher must be sole creator/author/owner")
    if state.get("rights_granted_elsewhere"):
        block("rights_granted_elsewhere", "rights to the submission were previously granted")
    if state.get("pending_litigation"):
        block("pending_litigation", "submission must be free of pending litigation")
    if state.get("sanctions_clear", True) is False:
        block("sanctions", "researcher is subject to sanctions/export restrictions")
    if state.get("ai_used") and state.get("ai_used_disclosed", True) is False:
        block("ai_undisclosed", "AI use must be disclosed on the submission form")

    fp7 = int(state.get("false_positives_7d") or 0)
    fp14 = int(state.get("false_positives_14d") or 0)
    fp30 = int(state.get("false_positives_30d") or 0)
    fp_total = int(state.get("false_positives_total") or fp30)
    ai = int(state.get("ai_hallucinated_30d") or 0)

    if fp7 >= 5:
        throttle_days = max(throttle_days, 7)
    if fp14 >= 10:
        throttle_days = max(throttle_days, 14)
    if fp30 >= 20 or fp_total >= 20:
        throttle_days = max(throttle_days, 30)
    if fp_total >= 30:
        banned = True
    if ai >= 2:
        throttle_days = max(throttle_days, 30)
    if ai >= 4:
        banned = True
    if tier == "new" and int(state.get("out_of_scope_7d") or 0) >= 10:
        throttle_days = max(throttle_days, 7)

    total_limit, in_scope_limit = PENDING_LIMITS.get(tier, (10, 10))
    pending_total = int(state.get("pending_total") or 0)
    pending_in_scope = int(state.get("pending_in_scope") or 0)
    if pending_in_scope >= in_scope_limit:
        block("pending_in_scope_limit", f"{pending_in_scope}/{in_scope_limit} pending in-scope")
    if pending_total >= total_limit:
        block("pending_total_limit", f"{pending_total}/{total_limit} pending total")

    can_submit = not reasons and not banned and throttle_days == 0
    return {
        "schema_version": "1.0.0",
        "record_type": "wordfence_researcher_decision",
        "program": "wordfence",
        "can_submit": can_submit,
        "banned": banned,
        "throttle_days": throttle_days,
        "pending_limit_total": total_limit,
        "pending_limit_in_scope": in_scope_limit,
        "remaining_pending_in_scope": max(0, in_scope_limit - pending_in_scope),
        "reasons": reasons,
    }
