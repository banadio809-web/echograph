"""Wordfence scope evaluation, including the temporary holiday window."""

from __future__ import annotations

from .models import Reason, finalize
from .taxonomy import COMMON_DANGEROUS, HIGH_THREAT, WORDFENCE_OUT

RULES_VERSION = "wordfence-2026-12-24"
TIERS = {
    "standard": {"other_threshold": 50000, "pending_limit": 10},
    "resourceful": {"other_threshold": 10000, "pending_limit": 25},
    "1337": {"other_threshold": 500, "pending_limit": 50},
}

_FILE_CLASSES = {
    "arbitrary_file_upload",
    "arbitrary_php_file_upload",
    "arbitrary_file_read",
    "arbitrary_php_file_read",
    "arbitrary_file_deletion",
    "arbitrary_php_file_deletion",
}
_ADMIN_CLASSES = {
    "auth_bypass_admin",
    "privilege_escalation_admin",
}


def _holiday_impact_is_proven(finding) -> bool:
    vuln_class = finding.vuln_class
    if vuln_class in _FILE_CLASSES:
        return finding.php_file_impact is True
    if vuln_class in _ADMIN_CLASSES:
        target = str(finding.target_privilege or "").strip().lower()
        return finding.admin_target is True or target in {
            "admin", "administrator", "site_administrator"
        }
    return True


def evaluate_wordfence(
    finding,
    plugin,
    researcher=None,
    wordfence_bounty_estimate_usd=None,
):
    from .models import Researcher

    researcher = researcher or Researcher()
    tier = TIERS.get(researcher.wordfence_tier, TIERS["standard"])
    reasons = []

    def add(rule, outcome, evidence):
        reasons.append(Reason(rule, outcome, evidence))

    if plugin.is_automattic:
        add("scope", "fail", "Automattic component routes to HackerOne first")
    if plugin.wordfence_out_of_scope_asset == "yes":
        add("scope", "fail", "listed out-of-scope asset")
    elif plugin.wordfence_out_of_scope_asset == "unknown":
        add(
            "scope",
            "warn",
            "wordfence_out_of_scope_asset unknown; verify before submission",
        )
    if plugin.tested_version_is_latest is False:
        add("scope", "fail", "not latest version")

    if finding.actor in {"unauthenticated", "subscriber", "customer"}:
        add("actor", "pass", f"actor {finding.actor}")
    elif finding.actor == "custom":
        if finding.custom_role_cap_equivalence in {"subscriber", "customer"}:
            add("actor", "pass", "custom role equivalent to Subscriber/Customer")
        elif finding.custom_role_cap_equivalence == "above":
            add("actor", "fail", "custom role above Subscriber/Customer")
        else:
            add("actor", "unknown", "custom_role_cap_equivalence missing")
    else:
        add(
            "actor",
            "fail",
            f"actor {finding.actor} out of scope (Contributor/Author/PR:H excluded)",
        )
    if finding.privileges_required == "high":
        add("actor", "fail", "PR:H excluded")

    vuln_class = finding.vuln_class
    if (
        vuln_class == "php_object_injection"
        and finding.object_injection_pop_chain == "none"
    ):
        add("type", "fail", "object injection without usable gadget excluded")
    elif vuln_class in WORDFENCE_OUT:
        add("type", "fail", f"type {vuln_class} explicitly out of scope")
    elif researcher.wordfence_slowdown and vuln_class not in HIGH_THREAT:
        add(
            "type",
            "fail",
            f"type {vuln_class} is outside the temporary high-threat-only window",
        )
    else:
        if researcher.wordfence_slowdown:
            threshold, band = 1000, "holiday high-threat"
            if not _holiday_impact_is_proven(finding):
                add(
                    "impact",
                    "fail",
                    "holiday scope requires PHP-file impact or an Administrator target",
                )
        elif vuln_class in HIGH_THREAT:
            threshold, band = 25, "high-threat"
        elif vuln_class in COMMON_DANGEROUS:
            threshold, band = 500, "common/dangerous"
        else:
            threshold = tier["other_threshold"]
            band = f"other ({researcher.wordfence_tier} tier)"

        installs = plugin.active_installs
        if installs is None:
            add("installs", "unknown", "active_installs missing")
        elif installs < threshold:
            add("installs", "fail", f"{installs} installs < {threshold} for {band}")
        else:
            add("installs", "pass", f"{installs} installs >= {threshold} for {band}")
            if not researcher.wordfence_slowdown:
                if (
                    band == "high-threat"
                    and 25 <= installs < 1000
                    and plugin.distribution != "wordpress_org"
                ):
                    add(
                        "listing",
                        "fail",
                        "25-999 high-threat must be WordPress.org listed",
                    )
                if (
                    band == "common/dangerous"
                    and 500 <= installs < 1000
                    and plugin.distribution != "wordpress_org"
                ):
                    add(
                        "listing",
                        "fail",
                        "500-999 stored XSS/SQLi must be WordPress.org listed; "
                        "premium excluded below 1,000",
                    )
        add("type", "pass", f"type {vuln_class} in {band} band")

    if (
        finding.cvss_score is not None
        and finding.cvss_score < 4.0
        and not finding.leverage_to_higher_impact
    ):
        add(
            "cvss",
            "fail",
            f"CVSS {finding.cvss_score} < 4.0 without leverage to higher impact",
        )
    if finding.submitted_elsewhere:
        add(
            "exclusivity",
            "fail",
            f"already submitted to {finding.submitted_elsewhere}; "
            "Wordfence must be sole recipient",
        )
    if researcher.wordfence_pending >= tier["pending_limit"]:
        add(
            "queue",
            "warn",
            f"Wordfence pending queue at {researcher.wordfence_pending}/"
            f"{tier['pending_limit']} ({researcher.wordfence_tier})",
        )
    return finalize(
        "wordfence",
        reasons,
        RULES_VERSION,
        bounty_estimate_usd=wordfence_bounty_estimate_usd,
    )
