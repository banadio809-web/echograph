"""Phase A (pre-audit) and Phase B (post-triage) eligibility evaluation engine.

Routing unknowns (mVDP cache MISSING/CORRUPT/STALE, installs unknown
offline) yield REVIEW, never a default PARK: PARK is reserved for
plugins/findings known to be out of scope on fresh, complete evidence.
"""

from __future__ import annotations

from typing import Any

from .decision import (
    MVDP_UNKNOWN_STATUSES, EligibilityDecision, ReportRoutingRevalidation,
    validate_decision_dict)
from .policy_loader import PolicyBundle, parse_iso_date

# Canonical role ordering from lowest privilege to highest.
ROLE_ORDER = (
    "unauth",
    "subscriber",
    "customer",
    "contributor",
    "author",
    "editor",
    "shop_manager",
    "administrator",
    "unfiltered_html",
)

ROLE_ALIASES = {
    "unauth": "unauth",
    "unauthenticated": "unauth",
    "anon": "unauth",
    "anonymous": "unauth",
    "none": "unauth",
    "pr:n": "unauth",
    "subscriber": "subscriber",
    "customer": "customer",
    "contributor": "contributor",
    "author": "author",
    "editor": "editor",
    "shop_manager": "shop_manager",
    "shopmanager": "shop_manager",
    "woo_shop_manager": "shop_manager",
    "admin": "administrator",
    "administrator": "administrator",
    "super_admin": "administrator",
    "unfiltered_html": "unfiltered_html",
}

PR_HIGH_ROLES = frozenset(
    {
        "author",
        "editor",
        "shop_manager",
        "administrator",
        "unfiltered_html",
    }
)

CLASS_ALIASES = {
    "business_logic": "business_logic_pricing",
    "business_logic_pricing": "business_logic_pricing",
    "pricing_logic": "business_logic_pricing",
    "open_redirect": "open_redirect",
    "cache_clearing": "cache_clearing",
    "cache_clear": "cache_clearing",
    "cache_purge": "cache_clearing",
    "admin_notice_dismissal": "admin_notice_dismissal",
    "notice_dismissal": "admin_notice_dismissal",
    "csv_injection": "csv_injection",
    "formula_injection": "csv_injection",
    "click_required_xss": "click_required_xss",
    "xss_click_required": "click_required_xss",
    "svg_upload_xss": "svg_upload_xss",
    "svg_xss": "svg_upload_xss",
    "blind_ssrf": "blind_ssrf",
    "minor_subscriber_write": "minor_subscriber_write",
    "minor_subscriber_mod": "minor_subscriber_write",
    "standalone_missing_auth": "standalone_missing_auth",
    "missing_auth_standalone": "standalone_missing_auth",
    "html_css_injection": "html_css_injection",
    "css_injection": "html_css_injection",
    "html_injection": "html_css_injection",
    "full_path_disclosure": "full_path_disclosure",
    "fpd": "full_path_disclosure",
    "sql_injection": "sqli",
    "sqli": "sqli",
    "rce": "rce",
    "remote_code_execution": "rce",
    "file_upload": "arbitrary_file_upload",
    "arbitrary_file_upload": "arbitrary_file_upload",
    "arbitrary_php_file_upload": "arbitrary_file_upload",
    "arbitrary_file_read": "arbitrary_file_read",
    "arbitrary_php_file_read": "arbitrary_file_read",
    "arbitrary_file_deletion": "arbitrary_file_deletion",
    "arbitrary_php_file_deletion": "arbitrary_file_deletion",
    "arbitrary_file_delete": "arbitrary_file_deletion",
    "arbitrary_option_update": "arbitrary_options_update",
    "arbitrary_options_update": "arbitrary_options_update",
    "auth_bypass": "auth_bypass",
    "authentication_bypass": "auth_bypass",
    "auth_bypass_admin": "auth_bypass",
    "authentication_bypass_to_admin": "auth_bypass",
    "priv_esc": "priv_esc",
    "privilege_escalation": "priv_esc",
    "privilege_escalation_admin": "priv_esc",
    "privilege_escalation_to_admin": "priv_esc",
    "lfi": "lfi",
    "local_file_inclusion": "lfi",
    "php_object_injection": "php_object_injection",
    "poi": "php_object_injection",
    "arbitrary_plugin_installation": "arbitrary_plugin_installation",
    "arbitrary_shortcode_execution": "arbitrary_shortcode_execution",
    "stored_xss": "stored_xss",
    "xss_stored": "stored_xss",
    "reflected_xss": "reflected_xss",
    "xss_reflected": "reflected_xss",
    "csrf_to_high_impact": "csrf_to_high_impact",
    "ssrf": "ssrf",
    "idor": "idor",
    "missing_auth_state_change": "missing_auth_state_change",
    "info_disclosure": "info_disclosure",
    "path_traversal_limited": "path_traversal_limited",
    "dos_unauth": "dos_unauth",
    "csrf_minor": "csrf_minor",
    "csrf": "csrf_to_high_impact",
    "rfi": "rfi",
    "remote_file_inclusion": "rfi",
    "broken_access_control": "broken_access_control",
    "priv_esc_non_admin": "priv_esc_non_admin",
    "privilege_escalation_non_admin": "priv_esc_non_admin",
    "auth_bypass_non_admin": "auth_bypass_non_admin",
    "arbitrary_content_deletion": "arbitrary_content_deletion",
    "directory_traversal": "directory_traversal",
    "limited_file_upload": "limited_file_upload",
    "sensitive_data_exposure": "sensitive_data_exposure",
    "constrained_lfi": "constrained_lfi",
    "arbitrary_registration": "arbitrary_registration",
    "low_priv_account_creation": "low_priv_account_creation",
    "enumeration": "enumeration",
    "private_content_disclosure": "private_content_disclosure",
    "attachment_idor": "attachment_idor",
    "contributor_stored_xss": "contributor_stored_xss",
    "dos": "dos_unauth",
    "denial_of_service": "dos_unauth",
}

GLOBAL_REJECTED_CLASSES = frozenset(
    {
        "business_logic_pricing",
        "open_redirect",
        "cache_clearing",
        "admin_notice_dismissal",
        "csv_injection",
        "click_required_xss",
        "svg_upload_xss",
        "blind_ssrf",
        "minor_subscriber_write",
        "standalone_missing_auth",
        "html_css_injection",
        "full_path_disclosure",
    }
)


def _normalize_token(value: str) -> str:
    return (
        value.strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
        .replace("/", "_")
    )


def normalize_role(role: str) -> str:
    key = _normalize_token(role)
    return ROLE_ALIASES.get(key, key)


def normalize_class(vuln_class: str) -> str:
    key = _normalize_token(vuln_class)
    return CLASS_ALIASES.get(key, key)


def normalize_complexity(value: str) -> str:
    raw = value.strip().upper()
    if raw.startswith("AC:"):
        raw = raw[3:]
    if raw in ("L", "LOW"):
        return "L"
    if raw in ("H", "HIGH"):
        return "H"
    return raw


def _is_automattic(slug: str, bundle: PolicyBundle) -> bool:
    s = slug.strip().lower()
    exact = {x.strip().lower() for x in bundle.automattic.get("exact_slugs", [])}
    if s in exact:
        return True
    prefixes = tuple(
        x.strip().lower() for x in bundle.automattic.get("prefixes", [])
    )
    return any(s.startswith(p) for p in prefixes if p)


def _own_bounty_entry(slug: str, bundle: PolicyBundle) -> dict[str, Any] | None:
    programs = bundle.own_bounty.get("programs", {})
    if not isinstance(programs, dict):
        return None
    entry = programs.get(slug.strip().lower())
    return entry if isinstance(entry, dict) else None


def _compute_install_risk(
    active_installs: int,
    applicable_floors: list[int],
    nominal_threshold: int = 10000,
    floor_multiplier: float = 3.0,
) -> tuple[str, list[str]]:
    reasons: list[str] = []
    if active_installs <= nominal_threshold:
        reasons.append(
            f"INSTALL-ELIGIBILITY-RISK: nominal active installs "
            f"({active_installs}) <= {nominal_threshold} "
            "(wp-post-author rejection lesson)."
        )
    min_positive_floor = min((f for f in applicable_floors if f > 0), default=0)
    if min_positive_floor > 0 and active_installs < floor_multiplier * min_positive_floor:
        reasons.append(
            f"INSTALL-ELIGIBILITY-RISK: active installs ({active_installs}) < "
            f"{floor_multiplier:g}x program floor ({min_positive_floor})."
        )
    if reasons:
        return "INSTALL-ELIGIBILITY-RISK", reasons
    return "NONE", []


def _max_role_label(roles: set[str]) -> str:
    best_idx = -1
    best_role = "NONE"
    for r in roles:
        if r in ROLE_ORDER:
            idx = ROLE_ORDER.index(r)
            if idx > best_idx:
                best_idx = idx
                best_role = r.upper()
    return best_role


def _is_patchstack_fresh(
    manifest: dict[str, Any], bundle: PolicyBundle
) -> tuple[bool, int | None]:
    raw_updated = manifest.get("last_updated")
    if not isinstance(raw_updated, str) or not raw_updated.strip():
        return False, None
    try:
        updated_date = parse_iso_date(raw_updated)
    except ValueError:
        return False, None
    age_days = (bundle.as_of - updated_date).days
    max_days = int(bundle.patchstack_standard.get("max_staleness_days", 1095))
    return age_days <= max_days, age_days


def _wordfence_tier_for_class(
    vuln_class: str, wf_policy: dict[str, Any]
) -> str | None:
    tiers = wf_policy.get("class_tiers", {})
    if not isinstance(tiers, dict):
        return None
    for tier_name, classes in tiers.items():
        if isinstance(classes, list) and vuln_class in classes:
            return tier_name
    return None


def _wordfence_floor_ok(
    tier_name: str,
    active_installs: int,
    is_wp_org_listed: bool,
    wf_policy: dict[str, Any],
) -> tuple[bool, int, bool]:
    floors = wf_policy.get("install_floors", {})
    rule = floors.get(tier_name)
    if not isinstance(rule, dict):
        return False, 0, False
    min_installs = int(rule.get("min_active_installs", 0))
    # WP.org listing required only below a band ceiling (25-999 high-threat,
    # 500-999 common/dangerous); legacy boolean still honoured.
    below = int(rule.get("requires_wp_org_listed_below", 0) or 0)
    requires_wp_org = bool(rule.get("requires_wp_org_listed", False)) or (
        below > 0 and active_installs < below
    )
    ok = active_installs >= min_installs and (
        not requires_wp_org or is_wp_org_listed
    )
    return ok, min_installs, requires_wp_org


def _wordfence_slowdown_impact_ok(
    vuln_class: str, finding: dict[str, Any]
) -> bool:
    """Require the specific high-impact outcome named by the slowdown scope."""
    if vuln_class in {
        "arbitrary_file_upload",
        "arbitrary_file_read",
        "arbitrary_file_deletion",
    }:
        return finding.get("php_file_impact") is True
    if vuln_class in {"auth_bypass", "priv_esc"}:
        target = str(
            finding.get("target_privilege", finding.get("impact_target", ""))
        ).strip().lower().replace("-", "_").replace(" ", "_")
        return finding.get("admin_target") is True or target in {
            "admin", "administrator", "site_administrator"
        }
    return True


def _routing_unknown_reason(manifest: dict[str, Any], mvdp_status: str) -> str | None:
    """Why routing is REVIEW (not PARK): unknown cache/installs evidence.

    Returns None when both mVDP membership and installs are known, so
    the caller can PARK on the merits. When evidence is unknown the
    plugin must surface as REVIEW instead of defaulting to PARK.
    """
    parts: list[str] = []
    if mvdp_status in MVDP_UNKNOWN_STATUSES:
        parts.append(f"mvdp_status={mvdp_status} (cache missing/corrupt/stale)")
    if installs_unknown_reason(manifest):
        parts.append("installs unknown offline (no WP.org metadata)")
    if not parts:
        return None
    return ("ROUTING_UNKNOWN: " + "; ".join(parts) + "; refresh mVDP index / "
            "supply installs metadata before relying on this routing.")


def installs_unknown_reason(manifest: dict[str, Any]) -> str | None:
    """Return INSTALLS_UNKNOWN_OFFLINE reason when installs were never resolved.

    True when both active_installs and active_installs_live are absent/None
    (offline zip run without WP.org metadata), as opposed to a real 0.
    """
    if manifest.get("active_installs") is None and manifest.get("active_installs_live") is None:
        offline = manifest.get("offline", True)
        return (
            "INSTALLS_UNKNOWN_OFFLINE: active installs unknown "
            f"(offline={offline}; no WP.org metadata override); "
            "install-based eligibility gates evaluated against 0; re-run "
            "with --online or a metadata override before relying on install floors."
        )
    return None


def _extract_manifest_fields(
    manifest: dict[str, Any],
) -> tuple[str, int, bool]:
    slug = str(manifest.get("slug", "")).strip().lower()
    if not slug:
        raise ValueError("Manifest missing non-empty 'slug'.")
    raw_installs = manifest.get("active_installs")
    if raw_installs is None:
        raw_installs = manifest.get("active_installs_live")
    # Quick-wins S8.3: installs unknown (offline) must be distinguishable
    # from a genuine 0; callers append installs_unknown_reason().
    if raw_installs is None:
        raw_installs = 0
    if isinstance(raw_installs, bool) or not isinstance(
        raw_installs, (int, float)
    ):
        raise ValueError("Manifest 'active_installs' must be numeric.")
    active_installs = max(0, int(raw_installs))
    if "is_wp_org_listed" in manifest:
        is_wp_org_listed = bool(manifest.get("is_wp_org_listed"))
    else:
        is_wp_org_listed = bool(manifest.get("wp_org_listed", False))
    return slug, active_installs, is_wp_org_listed


CONDITIONAL_FLAGS = {
    "reflected_xss": ("xss_runs_on_open", True),
    "csrf_to_high_impact": ("csrf_accepted_write", False),
    "dos_unauth": ("dos_whole_site", False),
    "idor": ("idor_significant", False),
    "broken_access_control": ("broken_access_significant", False),
}


def _conditional_blocker(vuln_class, finding, attacker_role):
    """Return blocker reason if a Patchstack conditional class lacks its flag."""
    if vuln_class == "arbitrary_shortcode_execution" and attacker_role not in (
        "unauth", "subscriber", "customer",
    ):
        return "CONDITIONAL_FAIL: shortcode execution accepted only for unauth/Subscriber/Customer."
    spec = CONDITIONAL_FLAGS.get(vuln_class)
    if spec is None:
        return None
    flag, default = spec
    if not bool(finding.get(flag, default)):
        return f"CONDITIONAL_FAIL: '{vuln_class}' requires finding flag {flag}=true."
    return None


def evaluate_plugin(
    manifest: dict[str, Any], bundle: PolicyBundle
) -> EligibilityDecision:
    """Phase A pre-audit check: can ANY class/role pass for this plugin?"""
    slug, active_installs, is_wp_org_listed = _extract_manifest_fields(manifest)
    mvdp_status = bundle.mvdp_cache.lookup_slug(slug)
    reasons: list[str] = []

    if bundle.mvdp_cache.warning:
        reasons.append(bundle.mvdp_cache.warning)

    _unknown_installs = installs_unknown_reason(manifest)
    if _unknown_installs:
        reasons.append(_unknown_installs)

    reasons.append(
        f"WINDOW_ACTIVE: {bundle.wordfence_window_name} as of {bundle.as_of.isoformat()}."
    )

    if _is_automattic(slug, bundle):
        reasons.append(
            f"OWNERSHIP_MATCH: '{slug}' matches Automattic component matcher; "
            "route to HackerOne first per Patchstack rule 5.2."
        )
        return EligibilityDecision(
            phase="PHASE_A",
            decision="ROUTE_HACKERONE",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    own_entry = _own_bounty_entry(slug, bundle)
    if own_entry is not None:
        reasons.append(
            f"OWN_BOUNTY: '{slug}' operates its own public bounty program "
            "(closed out of scope at Wordfence; Kadence lesson)."
        )
        return EligibilityDecision(
            phase="PHASE_A",
            decision="ROUTE_OWN_PROGRAM",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    eligible_classes: set[str] = set()
    allowed_roles: set[str] = set()
    applicable_floors: list[int] = []

    # 1. Patchstack mVDP (only when cache is valid and slug is listed).
    if mvdp_status == "LISTED":
        ps_mvdp = bundle.patchstack_mvdp
        mvdp_classes = set(ps_mvdp.get("accepted_classes", [])) - set(
            ps_mvdp.get("rejected_classes", [])
        )
        eligible_classes.update(mvdp_classes)
        allowed_roles.update(ps_mvdp.get("allowed_roles", []))
        reasons.append(
            "PATCHSTACK_MVDP_ELIGIBLE: slug listed in fresh mVDP index "
            "(no install min; Contributor allowed at 0.75x XP; Patchstack-first 6.6)."
        )

    # 2. Wordfence active window.
    wf = bundle.wordfence_active
    wf_eligible_tiers: list[str] = []
    for tier_name, classes in wf.get("class_tiers", {}).items():
        if not isinstance(classes, list):
            continue
        ok, min_floor, req_wporg = _wordfence_floor_ok(
            tier_name, active_installs, is_wp_org_listed, wf
        )
        if min_floor > 0:
            applicable_floors.append(min_floor)
        if ok:
            eligible_classes.update(classes)
            allowed_roles.update(wf.get("allowed_roles", []))
            wf_eligible_tiers.append(tier_name)
        else:
            wp_note = " + WP.org listed" if req_wporg and not is_wp_org_listed else ""
            reasons.append(
                f"WORDFENCE_TIER_SKIPPED: tier '{tier_name}' requires "
                f"{min_floor}+ active installs{wp_note} (got {active_installs})."
            )
    if wf_eligible_tiers:
        reasons.append(
            f"WORDFENCE_ELIGIBLE: window '{bundle.wordfence_window_name}' "
            f"tiers={sorted(wf_eligible_tiers)}."
        )

    # 3. Patchstack Standard.
    ps_std = bundle.patchstack_standard
    ps_fresh, age_days = _is_patchstack_fresh(manifest, bundle)
    install_rules = ps_std.get("install_rules", {})
    std_min = int(install_rules.get("standard_min_installs", 1000))
    band_min = int(install_rules.get("low_install_band_min", 100))
    band_max = int(install_rules.get("low_install_band_max", 999))
    band_cvss = float(install_rules.get("low_install_band_min_cvss", 8.5))
    applicable_floors.append(std_min)

    if not ps_fresh:
        age_text = f"{age_days}d" if age_days is not None else "unknown"
        reasons.append(
            f"PATCHSTACK_STD_SKIPPED: last_updated age ({age_text}) exceeds "
            "3-year freshness limit."
        )
    elif active_installs >= std_min:
        eligible_classes.update(ps_std.get("accepted_classes", []))
        allowed_roles.update(ps_std.get("allowed_roles", []))
        reasons.append(
            f"PATCHSTACK_STD_ELIGIBLE: {active_installs} >= {std_min} installs."
        )
    elif band_min <= active_installs <= band_max:
        eligible_classes.update(ps_std.get("accepted_classes", []))
        allowed_roles.update(ps_std.get("allowed_roles", []))
        reasons.append(
            f"PATCHSTACK_STD_CONDITIONAL: {active_installs} in {band_min}-{band_max} "
            f"band; requires CVSS >= {band_cvss} in Phase B."
        )
    else:
        reasons.append(
            f"PATCHSTACK_STD_SKIPPED: {active_installs} active installs below "
            f"minimum band ({band_min})."
        )

    # Strip any globally rejected classes from the Phase A mask.
    eligible_classes -= GLOBAL_REJECTED_CLASSES

    install_risk_flag, risk_reasons = _compute_install_risk(
        active_installs, applicable_floors
    )
    reasons.extend(risk_reasons)

    max_role_label = _max_role_label(allowed_roles) if allowed_roles else "NONE"
    role_mask = {cls: max_role_label for cls in eligible_classes}

    if eligible_classes and allowed_roles:
        decision = "AUDIT"
        max_role = max_role_label
    else:
        _unknown = _routing_unknown_reason(manifest, mvdp_status)
        if _unknown:
            decision = "REVIEW"
            max_role = "NONE"
            role_mask = {}
            reasons.append(_unknown)
            reasons.append(
                "PHASE_A_REVIEW: no route established and routing evidence "
                "unknown; not parked, not eligible -- refresh evidence, re-evaluate."
            )
        else:
            decision = "PARK"
            max_role = "NONE"
            role_mask = {}
            reasons.append(
                "PHASE_A_PARK: no eligible program/tier can accept any class for this plugin."
            )

    return EligibilityDecision(
        phase="PHASE_A",
        decision=decision,
        eligible_classes=tuple(sorted(eligible_classes)),
        max_attacker_role=max_role,
        role_mask=role_mask,
        install_risk_flag=install_risk_flag,
        policy_version=bundle.policy_version,
        mvdp_status=mvdp_status,
        reasons=tuple(reasons),
    )


def evaluate_finding(
    manifest: dict[str, Any],
    finding: dict[str, Any],
    bundle: PolicyBundle,
) -> EligibilityDecision:
    """Phase B post-triage check for a single concrete finding."""
    slug, active_installs, is_wp_org_listed = _extract_manifest_fields(manifest)
    if "is_wp_org_listed" in finding:
        is_wp_org_listed = bool(finding["is_wp_org_listed"])
    elif "wp_org_listed" in finding:
        is_wp_org_listed = bool(finding["wp_org_listed"])

    raw_class = str(finding.get("vuln_class", "")).strip()
    raw_role = str(finding.get("attacker_role", "")).strip()
    if not raw_class or not raw_role:
        raise ValueError(
            "Finding must include non-empty 'vuln_class' and 'attacker_role'."
        )

    vuln_class = normalize_class(raw_class)
    attacker_role = normalize_role(raw_role)
    cvss_raw = finding.get("cvss")
    cvss = float(cvss_raw) if cvss_raw is not None else 0.0
    attack_complexity = normalize_complexity(
        str(finding.get("attack_complexity", "L"))
    )
    near_default = bool(finding.get("near_default", True))

    mvdp_status = bundle.mvdp_cache.lookup_slug(slug)
    reasons: list[str] = []

    if bundle.mvdp_cache.warning:
        reasons.append(bundle.mvdp_cache.warning)

    _unknown_installs = installs_unknown_reason(manifest)
    if _unknown_installs:
        reasons.append(_unknown_installs)

    reasons.append(
        f"WINDOW_ACTIVE: {bundle.wordfence_window_name} as of {bundle.as_of.isoformat()}."
    )

    # 1. Ownership & own-bounty short-circuits.
    if _is_automattic(slug, bundle):
        reasons.append(
            f"OWNERSHIP_MATCH: '{slug}' matches Automattic component matcher; "
            "route to HackerOne first per Patchstack rule 5.2."
        )
        return EligibilityDecision(
            phase="PHASE_B",
            decision="ROUTE_HACKERONE",
            eligible_classes=(vuln_class,),
            max_attacker_role=attacker_role.upper()
            if attacker_role in ROLE_ORDER
            else "NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    if _own_bounty_entry(slug, bundle) is not None:
        reasons.append(
            f"OWN_BOUNTY: '{slug}' operates its own public bounty program "
            "(closed out of scope at Wordfence; Kadence lesson)."
        )
        return EligibilityDecision(
            phase="PHASE_B",
            decision="ROUTE_OWN_PROGRAM",
            eligible_classes=(vuln_class,),
            max_attacker_role=attacker_role.upper()
            if attacker_role in ROLE_ORDER
            else "NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    # 2. Hard-park PR:H roles.
    if attacker_role in PR_HIGH_ROLES:
        reasons.append(
            f"PR_HIGH_HARD_PARK: role '{attacker_role}' is excluded across all "
            "targeted programs."
        )
        return EligibilityDecision(
            phase="PHASE_B",
            decision="PARK",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    # 3. Hard-park globally rejected classes.
    if vuln_class in GLOBAL_REJECTED_CLASSES:
        reasons.append(
            f"REJECTED_CLASS: '{vuln_class}' is explicitly rejected as out-of-scope "
            "or non-payable."
        )
        return EligibilityDecision(
            phase="PHASE_B",
            decision="PARK",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    # 4. Evaluate Patchstack mVDP first (Patchstack-first rule 6.6).
    if mvdp_status == "LISTED":
        ps_mvdp = bundle.patchstack_mvdp
        mvdp_allowed_roles = set(ps_mvdp.get("allowed_roles", []))
        mvdp_accepted = set(ps_mvdp.get("accepted_classes", []))
        mvdp_rejected = set(ps_mvdp.get("rejected_classes", []))
        cond_block = _conditional_blocker(vuln_class, finding, attacker_role)
        if cond_block:
            reasons.append(cond_block)
        if (
            cond_block is None
            and attacker_role in mvdp_allowed_roles
            and vuln_class in mvdp_accepted
            and vuln_class not in mvdp_rejected
        ):
            xp_mult = ps_mvdp.get("role_xp_multipliers", {}).get(
                attacker_role, 1.0
            )
            xp_note = (
                f" ({xp_mult}x XP multiplier)" if xp_mult != 1.0 else ""
            )
            reasons.append(
                f"ROUTE_PATCHSTACK_MVDP: '{slug}' is mVDP-listed; class "
                f"'{vuln_class}' and role '{attacker_role}' accepted{xp_note} "
                "(Patchstack-first rule 6.6)."
            )
            if attack_complexity == "H":
                reasons.append(
                    "MVDP_AC_HIGH: AC:H accepted under mVDP if exploitation path is realistic."
                )
            return EligibilityDecision(
                phase="PHASE_B",
                decision="ROUTE_PATCHSTACK",
                eligible_classes=(vuln_class,),
                max_attacker_role=attacker_role.upper(),
                role_mask={},
                install_risk_flag="NONE",
                policy_version=bundle.policy_version,
                mvdp_status=mvdp_status,
                reasons=tuple(reasons),
            )
        reasons.append(
            f"MVDP_NOT_APPLICABLE: class='{vuln_class}', role='{attacker_role}' "
            "not accepted under mVDP."
        )

    # Contributor is strictly rejected outside valid mVDP-listed slugs.
    # Unknown cache: REVIEW, not PARK (membership may hold once refreshed).
    if attacker_role == "contributor":
        _contrib_unknown = mvdp_status in MVDP_UNKNOWN_STATUSES
        reasons.append(
            "CONTRIBUTOR_OUTSIDE_MVDP: Contributor role is excluded outside "
            "fresh Patchstack mVDP-listed slugs (program page governs)."
        )
        if _contrib_unknown:
            reasons.append(
                f"CONTRIBUTOR_ROUTING_UNKNOWN: mvdp_status={mvdp_status}; "
                "listing unconfirmed -- refresh cache before PARK-ing."
            )
        return EligibilityDecision(
            phase="PHASE_B",
            decision="REVIEW" if _contrib_unknown else "PARK",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    # Outside mVDP, near-default setup and AC:L apply to the normal program
    # routes. The temporary Wordfence high-threat window has its own explicit
    # attacker/install/type gates and must not inherit these unrelated limits.
    wf = bundle.wordfence_active
    wf_tier = _wordfence_tier_for_class(vuln_class, wf)
    wf_slowdown_candidate = (
        bundle.wordfence_window_name == "wordfence-slowdown"
        and wf_tier is not None
        and attacker_role in set(wf.get("allowed_roles", []))
        and _wordfence_floor_ok(
            wf_tier, active_installs, is_wp_org_listed, wf
        )[0]
        and not (manifest.get("is_premium") and active_installs < 1000)
    )
    non_mvdp_blockers: list[str] = []
    if not near_default and not wf_slowdown_candidate:
        non_mvdp_blockers.append(
            "PRECONDITION_FAIL: near_default=false is disallowed outside mVDP."
        )
    if attack_complexity != "L" and not wf_slowdown_candidate:
        non_mvdp_blockers.append(
            f"COMPLEXITY_FAIL: AC:{attack_complexity} exceeds AC:L ceiling outside mVDP."
        )
    if non_mvdp_blockers:
        reasons.extend(non_mvdp_blockers)
        return EligibilityDecision(
            phase="PHASE_B",
            decision="PARK",
            eligible_classes=(),
            max_attacker_role="NONE",
            role_mask={},
            install_risk_flag="NONE",
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )

    applicable_floors: list[int] = []

    # 5. Evaluate Wordfence active window.
    wf = bundle.wordfence_active
    wf_allowed_roles = set(wf.get("allowed_roles", []))
    wf_tier = _wordfence_tier_for_class(vuln_class, wf)
    if manifest.get("is_premium") and active_installs < 1000:
        reasons.append("WORDFENCE_PREMIUM_EXCLUDED: premium plugins excluded below 1,000 installs.")
        wf_tier = None
    wf_impact_ok = (
        bundle.wordfence_window_name != "wordfence-slowdown"
        or _wordfence_slowdown_impact_ok(vuln_class, finding)
    )
    if (
        wf_tier is not None
        and attacker_role in wf_allowed_roles
        and wf_impact_ok
    ):
        ok, min_floor, req_wporg = _wordfence_floor_ok(
            wf_tier, active_installs, is_wp_org_listed, wf
        )
        applicable_floors.append(min_floor)
        if ok:
            install_risk_flag, risk_reasons = _compute_install_risk(
                active_installs, [min_floor]
            )
            reasons.append(
                f"ROUTE_WORDFENCE_PASS: '{vuln_class}' ({wf_tier}) passes "
                f"'{bundle.wordfence_window_name}' ({active_installs} >= {min_floor})."
            )
            reasons.extend(risk_reasons)
            return EligibilityDecision(
                phase="PHASE_B",
                decision="ROUTE_WORDFENCE",
                eligible_classes=(vuln_class,),
                max_attacker_role=attacker_role.upper(),
                role_mask={},
                install_risk_flag=install_risk_flag,
                policy_version=bundle.policy_version,
                mvdp_status=mvdp_status,
                reasons=tuple(reasons),
            )
        wp_note = " + WP.org listed" if req_wporg and not is_wp_org_listed else ""
        reasons.append(
            f"WORDFENCE_FLOOR_FAIL: tier '{wf_tier}' requires "
            f"{min_floor}+ active installs{wp_note} (got {active_installs})."
        )
    else:
        if (
            wf_tier is not None
            and attacker_role in wf_allowed_roles
            and not wf_impact_ok
        ):
            reasons.append(
                f"WORDFENCE_IMPACT_EVIDENCE_REQUIRED: '{vuln_class}' requires "
                "proof of PHP-file impact or an Administrator target during "
                "the holiday window."
            )
        else:
            reasons.append(
                f"WORDFENCE_CLASS_EXCLUDED: '{vuln_class}' not eligible in "
                f"'{bundle.wordfence_window_name}'."
            )

    # Dec-Jan slowdown only excludes these classes from Wordfence; another
    # applicable program may still accept the finding.
    in_slowdown = bundle.wordfence_window_name == "wordfence-slowdown"
    if in_slowdown:
        accepted_slow = {
            "rce",
            "arbitrary_file_upload",
            "arbitrary_file_read",
            "arbitrary_file_deletion",
            "arbitrary_options_update",
            "auth_bypass",
            "priv_esc",
        }
        if vuln_class not in accepted_slow:
            reasons.append(
                f"WORDFENCE_SLOWDOWN_EXCLUDED: '{vuln_class}' is not in the Dec 15 – Jan 15 "
                "Wordfence high-threat list "
                + str(sorted(accepted_slow))
                + "; continuing evaluation against other programs."
            )

    # 6. Evaluate Patchstack Standard.
    ps_std = bundle.patchstack_standard
    ps_allowed_roles = set(ps_std.get("allowed_roles", []))
    ps_accepted = set(ps_std.get("accepted_classes", []))
    ps_fresh, age_days = _is_patchstack_fresh(manifest, bundle)
    install_rules = ps_std.get("install_rules", {})
    std_min = int(install_rules.get("standard_min_installs", 1000))
    band_min = int(install_rules.get("low_install_band_min", 100))
    band_max = int(install_rules.get("low_install_band_max", 999))
    band_cvss = float(install_rules.get("low_install_band_min_cvss", 8.5))
    applicable_floors.append(std_min)

    if not ps_fresh:
        age_text = f"{age_days}d" if age_days is not None else "unknown"
        reasons.append(
            f"PATCHSTACK_STD_STALE: last_updated age ({age_text}) exceeds 3-year limit."
        )
    elif attacker_role not in ps_allowed_roles:
        reasons.append(
            f"PATCHSTACK_STD_ROLE_FAIL: role '{attacker_role}' not permitted."
        )
    elif vuln_class not in ps_accepted or vuln_class in set(ps_std.get("rejected_classes", [])):
        reasons.append(
            f"PATCHSTACK_STD_CLASS_FAIL: class '{vuln_class}' not accepted."
        )
    elif _conditional_blocker(vuln_class, finding, attacker_role):
        reasons.append(_conditional_blocker(vuln_class, finding, attacker_role))
    elif active_installs >= std_min:
        install_risk_flag, risk_reasons = _compute_install_risk(
            active_installs, [std_min]
        )
        reasons.append(
            f"ROUTE_PATCHSTACK_STD: {active_installs} >= {std_min} installs; "
            f"class '{vuln_class}', role '{attacker_role}' accepted."
        )
        reasons.extend(risk_reasons)
        return EligibilityDecision(
            phase="PHASE_B",
            decision="ROUTE_PATCHSTACK",
            eligible_classes=(vuln_class,),
            max_attacker_role=attacker_role.upper(),
            role_mask={},
            install_risk_flag=install_risk_flag,
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )
    elif band_min <= active_installs <= band_max and cvss >= band_cvss:
        install_risk_flag, risk_reasons = _compute_install_risk(
            active_installs, [band_min]
        )
        reasons.append(
            f"ROUTE_PATCHSTACK_STD_HIGH_CVSS: {active_installs} in "
            f"{band_min}-{band_max} band with CVSS {cvss} >= {band_cvss}."
        )
        reasons.extend(risk_reasons)
        return EligibilityDecision(
            phase="PHASE_B",
            decision="ROUTE_PATCHSTACK",
            eligible_classes=(vuln_class,),
            max_attacker_role=attacker_role.upper(),
            role_mask={},
            install_risk_flag=install_risk_flag,
            policy_version=bundle.policy_version,
            mvdp_status=mvdp_status,
            reasons=tuple(reasons),
        )
    else:
        reasons.append(
            f"PATCHSTACK_STD_INSTALL_FAIL: {active_installs} active installs "
            f"(CVSS={cvss}) did not meet >= {std_min} or {band_min}-{band_max} "
            f"with CVSS >= {band_cvss}."
        )

    install_risk_flag, risk_reasons = _compute_install_risk(
        active_installs, applicable_floors
    )
    reasons.extend(risk_reasons)
    _unknown_b = _routing_unknown_reason(manifest, mvdp_status)
    _decision_b = "REVIEW" if _unknown_b else "PARK"
    if _unknown_b:
        reasons.append(_unknown_b)
    reasons.append(
        "PHASE_B_PARK: finding did not satisfy any active program route."
        if _decision_b == "PARK"
        else "PHASE_B_REVIEW: no route satisfied and routing evidence unknown; "
             "not parked -- refresh evidence, re-evaluate."
    )
    return EligibilityDecision(
        phase="PHASE_B",
        decision=_decision_b,
        eligible_classes=(),
        max_attacker_role="NONE",
        role_mask={},
        install_risk_flag=install_risk_flag,
        policy_version=bundle.policy_version,
        mvdp_status=mvdp_status,
        reasons=tuple(reasons),
    )


def revalidate_report_routing(
    previous_decision: EligibilityDecision | dict[str, Any],
    manifest: dict[str, Any],
    finding: dict[str, Any],
    bundle: PolicyBundle,
    scanned_source_sha256: str | None,
    current_source_sha256: str | None,
) -> ReportRoutingRevalidation:
    """Re-evaluate Cog 2 routing and source currency before report readiness.

    A current route is only one report gate; this result never marks a packet
    ready and does not replace human review or lab evidence.
    """
    if isinstance(previous_decision, EligibilityDecision):
        previous = previous_decision.to_dict()
    else:
        previous = dict(previous_decision)
        validate_decision_dict(previous)
    current = evaluate_finding(manifest, finding, bundle)
    scanned_hash = (str(scanned_source_sha256).strip().lower()
                    if scanned_source_sha256 else None)
    current_hash = (str(current_source_sha256).strip().lower()
                    if current_source_sha256 else None)
    source_current = bool(scanned_hash and current_hash
                          and scanned_hash == current_hash)
    policy_current = previous["policy_version"] == current.policy_version
    decision_fields = (
        "phase", "decision", "eligible_classes", "max_attacker_role",
        "install_risk_flag", "mvdp_status")
    current_data = current.to_dict()
    decision_unchanged = all(
        previous[key] == current_data[key] for key in decision_fields)
    reasons = []
    if not scanned_hash or not current_hash:
        reasons.append("SOURCE_HASH_UNKNOWN: both scanned and current hashes are required.")
    elif not source_current:
        reasons.append("SOURCE_CHANGED: report source differs from scanned source.")
    if not policy_current:
        reasons.append("POLICY_CHANGED: Cog 2 policy snapshot has changed.")
    if not decision_unchanged:
        reasons.append("ROUTE_CHANGED: current Cog 2 route differs from stored decision.")
    if not reasons:
        reasons.append("ROUTING_CURRENT: source, policy, and route are unchanged.")
    return ReportRoutingRevalidation(
        previous_decision=previous,
        current_decision=current,
        scanned_source_sha256=scanned_hash,
        current_source_sha256=current_hash,
        source_current=source_current,
        policy_current=policy_current,
        decision_unchanged=decision_unchanged,
        routing_current=(source_current and policy_current
                         and decision_unchanged),
        reasons=tuple(reasons))
