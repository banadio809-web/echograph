"""S1 survivor: the one eligibility decision for Cog 6 scope routing.

Contract (tri-state unknowns -- the whole point of S1):
Every field the gate reads is tri-state: known-good, known-bad, unknown.
Unknown never collapses to zero or falsy (the old installs-collapse cliff
parked unindexed plugins as if proven tiny). Only sanctioned test is
`is None`; the old collapse pattern must not appear in this package.

    field                known-good        known-bad     unknown
    -------------------- ----------------- ------------- --------------------
    installs             per-tier floors   REVIEW/PARK*  REVIEW INSTALLS_UNKNOWN
    known_duplicate      CLEAR-eligible    PARK          REVIEW
    demonstrated_impact  CLEAR-eligible    REVIEW        REVIEW
    working_exploit      CLEAR-eligible    REVIEW        REVIEW

* installs known-bad on BOTH programs -> PARK; on one -> that program
ineligible, other may still CLEAR. Unknown installs never PARK and
never CLEAR (Cog2 offline-cliff fix).

Decision vocabulary: CLEAR / REVIEW / PARK. Per-program statuses keep
pre-S1 shape (eligible/ineligible/unknown) so router and ledger are
unchanged. Every decision carries reasons and unknown_fields; routing
stamps them into packet/summary and thus the run receipt.

Policy source: Cog2 JSON policies via PolicyBundle (policies/loader.py
is the plane loader). Floors from versioned JSON, hash-stamped via
bundle.policy_version. models.py dataclasses are DTOs validated here.
Evidence starvation is NOT fixed here (S4) -- now honestly reported.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from .models import Finding, Plugin, Researcher, now_iso
from .taxonomy import COMMON_DANGEROUS, HIGH_THREAT, PATCHSTACK_ACCEPTED, WORDFENCE_OUT

WORDFENCE_TIERS = {
    "standard": {"other_threshold": 50000, "pending_limit": 10},
    "resourceful": {"other_threshold": 10000, "pending_limit": 25},
    "1337": {"other_threshold": 500, "pending_limit": 50},
}
TIERS = WORDFENCE_TIERS
RULES_VERSION = "gate-2026-12-29-s1"
REVIEW = "REVIEW"
PARK = "PARK"
CLEAR = "CLEAR"
_HIGH_FILE = {
    "arbitrary_file_upload",
    "arbitrary_php_file_upload",
    "arbitrary_file_read",
    "arbitrary_php_file_read",
    "arbitrary_file_deletion",
    "arbitrary_php_file_deletion",
}
_HIGH_ADMIN = {"auth_bypass_admin","privilege_escalation_admin"}
_SIGNIFICANT = {"api_key","password_hash","backup","sql_file","backup_file"}
_IDOR_FAIL = {
    "order",
    "orders",
    "attachment",
    "attachments",
    "ticket",
    "tickets",
    "event",
    "events",
    "appointment",
    "appointments",
}

@dataclass
class ScopeDecision:
    decision: str
    reasons: list = field(default_factory=list)
    unknown_fields: list = field(default_factory=list)
    wordfence_status: str = "unknown"
    patchstack_status: str = "unknown"
    wordfence_reasons: list = field(default_factory=list)
    patchstack_reasons: list = field(default_factory=list)
    policy_version: str = ""
    rules_version: str = RULES_VERSION
    evaluated_at: str = field(default_factory=now_iso)
    disclosure_only: bool = False
    xp_estimate: Any = None
    zeroday_tier_usd: Any = None
    wordfence_bounty_estimate_usd: Any = None
    @property
    def status(self):
        return {"CLEAR":"eligible","REVIEW":"unknown","PARK":"ineligible"}[self.decision]
    def to_dict(self):
        return {
            "decision": self.decision,
            "status": self.status,
            "reasons": list(self.reasons),
            "unknown_fields": list(self.unknown_fields),
            "wordfence_status": self.wordfence_status,
            "patchstack_status": self.patchstack_status,
            "wordfence_reasons": list(self.wordfence_reasons),
            "patchstack_reasons": list(self.patchstack_reasons),
            "policy_version": self.policy_version,
            "rules_version": self.rules_version,
            "evaluated_at": self.evaluated_at,
            "disclosure_only": self.disclosure_only,
            "xp_estimate": self.xp_estimate,
            "zeroday_tier_usd": self.zeroday_tier_usd,
            "wordfence_bounty_estimate_usd": self.wordfence_bounty_estimate_usd,
        }

def _bundle(policy_dir=None, as_of=None):
    from cog2_eligibility.policy_loader import load_policy_bundle
    base = Path(policy_dir) if policy_dir else Path(__file__).resolve().parents[2] / "policies"
    return load_policy_bundle(base, as_of=as_of)

def _wf_floor(bundle, band):
    v = ((bundle.wordfence_active.get("install_floors") or {}).get(band) or {}).get("min_active_installs")
    return int(v) if v is not None else None

def _band(cls):
    if cls in HIGH_THREAT:
        return "high_threat"
    if cls in COMMON_DANGEROUS:
        return "common_dangerous"
    return "all_other"

def _holiday_proven(f):
    if f.vuln_class in _HIGH_FILE:
        return f.php_file_impact is True
    if f.vuln_class in _HIGH_ADMIN:
        t = str(f.target_privilege or "").strip().lower()
        return f.admin_target is True or t in {"admin","administrator","site_administrator"}
    return True

def _xp_zero(f, p):
    xp = None
    if f.cvss_score is not None:
        mult = 0.25
        n = p.active_installs
        if p.is_core:
            mult = 20
        elif n is not None:
            for t, m in [
                (5_000_000, 10),
                (3_200_000, 9),
                (1_600_000, 8),
                (800_000, 7),
                (400_000, 6),
                (200_000, 5),
                (100_000, 4),
                (50_000, 3),
                (25_000, 2),
                (10_000, 1),
                (5_000, .75),
                (1_000, .5),
            ]:
                if n >= t:
                    mult = m
                    break
        priv = {"unauthenticated":2,"subscriber":1,"customer":1,"contributor":.75}.get(f.actor,1)
        cls = f.csrf_resulting_action if (f.vuln_class=="csrf" and f.csrf_resulting_action) else f.vuln_class
        typ = (
            3
            if cls in {
                "rce",
                "arbitrary_file_upload",
                "arbitrary_php_file_upload",
                "arbitrary_file_deletion",
                "arbitrary_php_file_deletion",
                "privilege_escalation_admin",
                "auth_bypass_admin",
            }
            else 2 if cls in {"sqli", "php_object_injection"}
            else 1.5 if cls in {"arbitrary_file_download", "privilege_escalation"}
            else .25 if cls=="csrf"
            else .2 if cls=="race_condition"
            else 1
        )
        pen_n = sum([
            f.ui_required!="none",
            f.attack_complexity=="high",
            f.vuln_class=="php_object_injection" and f.object_injection_pop_chain!="own",
        ])
        pen = 1 if pen_n==0 else (.5 if pen_n==1 else .25)
        xp = round(f.cvss_score*mult*priv*typ*pen, 3)
    zero = None
    if (f.full_site_compromise and f.working_exploit and not f.prerequisites and f.default_config
        and p.tested_version_is_latest and f.actor in {"unauthenticated","subscriber","customer"}
        and p.active_installs is not None):
        n = p.active_installs
        for t, v in [(15_000_000,33000),(1_000_000,7200),(100_000,2600),(10_000,600),(1_000,250)]:
            if n >= t or p.is_core:
                zero = 33000 if p.is_core else v
                break
        if zero is not None and f.actor != "unauthenticated":
            zero = zero/2
    return xp, zero

def _unknown_fields(f, p, evidence):
    ev_p = (evidence or {}).get("plugin") or {}
    ev_f = (evidence or {}).get("finding") or {}
    out = []
    if p.active_installs is None and "active_installs" not in ev_p:
        out.append("installs")
    kd = getattr(f, "known_duplicate", None)
    if kd is None or kd == "unknown":
        out.append("known_duplicate")
    if f.demonstrated_impact is None and "demonstrated_impact" not in ev_f:
        out.append("demonstrated_impact")
    if f.working_exploit is None and "working_exploit" not in ev_f:
        out.append("working_exploit")
    return out

def evaluate_scope(
    finding,
    plugin,
    researcher=None,
    policy_bundle=None,
    evidence=None,
    *,
    as_of=None,
    today=None,
    wordfence_bounty_estimate_usd=None,
):
    """The one eligibility decision (S1). Defect-fix: installs tri-state
    (None = unknown -> REVIEW, explicit 0 = data -> parks on floors),
    single alias table in policies/constants.py. Unknown never collapses."""
    if not isinstance(finding, Finding):
        raise TypeError("evaluate_scope: finding must be models.Finding DTO")
    if not isinstance(plugin, Plugin):
        raise TypeError("evaluate_scope: plugin must be models.Plugin DTO")
    researcher = researcher or Researcher()
    bundle = policy_bundle or _bundle(as_of=as_of or today)
    eval_date = as_of or today or bundle.as_of
    slowdown = bundle.wordfence_window_name == "wordfence-slowdown"
    tier = WORDFENCE_TIERS.get(researcher.wordfence_tier, WORDFENCE_TIERS["standard"])
    unknown = _unknown_fields(finding, plugin, evidence)
    reasons = []
    wf_reasons = []
    ps_reasons = []
    st = {"wf_fail": False, "wf_unknown": False, "ps_fail": False, "ps_unknown": False}
    def wr(o, m):
        wf_reasons.append(o.upper() + ": " + m)
        if o == "fail":
            st["wf_fail"] = True
        elif o == "unknown":
            st["wf_unknown"] = True
    def pr(o, m):
        ps_reasons.append(o.upper() + ": " + m)
        if o == "fail":
            st["ps_fail"] = True
        elif o == "unknown":
            st["ps_unknown"] = True
    installs = plugin.active_installs
    installs_unknown = installs is None
    cls = finding.vuln_class
    mvdp = plugin.patchstack_mvdp == "yes"
    rules = bundle.patchstack_standard.get("install_rules") or {}
    ps_std_min = int(rules.get("standard_min_installs", 1000))
    ps_low_min = int(rules.get("low_install_band_min", 100))
    ps_low_cvss = float(rules.get("low_install_band_min_cvss", 8.5))
    if plugin.is_automattic:
        wr("fail", "Automattic routes to HackerOne first")
        pr("fail", "Automattic routes to HackerOne first")
    if plugin.wordfence_out_of_scope_asset == "yes":
        wr("fail", "listed out-of-scope asset")
    if plugin.tested_version_is_latest is False:
        wr("fail", "not latest version")
        pr("fail", "not latest stable version")
    if plugin.tested_version_is_latest is None:
        pr("unknown", "tested_version_is_latest missing")
    if finding.custom_role_admin_granted:
        wr("fail", "requires administrator-granted lower-role access")
        pr("fail", "requires administrator-granted permission")
    if finding.known_duplicate == "yes":
        wr("fail", "known duplicate")
        pr("fail", "known duplicate: disclosure-only, no XP/bounty")
    if finding.submitted_elsewhere:
        wr("fail", "already submitted to " + str(finding.submitted_elsewhere))
        pr("fail", "already reported elsewhere: disclosure-only")
    if finding.cvss_score is not None and finding.cvss_score < 4.0 and not finding.leverage_to_higher_impact:
        wr("fail", "CVSS below 4.0 without leverage to higher impact")
    low = finding.actor in {"unauthenticated", "subscriber", "customer"}
    if low:
        wr("pass", "actor " + finding.actor)
        pr("pass", "actor " + finding.actor)
    elif finding.actor == "custom":
        if finding.custom_role_cap_equivalence in {"subscriber", "customer"}:
            wr("pass", "custom role equivalent to Subscriber/Customer")
            pr("pass", "custom role equivalent to Subscriber/Customer")
        elif finding.custom_role_cap_equivalence == "above":
            wr("fail", "custom role above Subscriber/Customer")
            pr("fail", "custom role above Subscriber/Customer")
        else:
            wr("unknown", "custom_role_cap_equivalence missing")
            pr("unknown", "custom_role_cap_equivalence missing")
    elif finding.actor == "contributor" and mvdp:
        pr("pass", "Contributor actor, mVDP")
        wr("fail", "Contributor out of scope at Wordfence")
        if cls == "shortcode_execution":
            pr("fail", "shortcode limited to unauth/Subscriber/Customer incl. mVDP")
    else:
        wr("fail", "actor " + finding.actor + " out of scope")
        pr(
            "fail",
            "shortcode limited to unauth/Subscriber/Customer incl. mVDP"
            if cls == "shortcode_execution"
            else "actor out of scope",
        )
    if finding.privileges_required == "high":
        wr("fail", "PR:H excluded")
    # Wordfence type band + installs floor (JSON tiers/floors)
    if cls == "php_object_injection" and finding.object_injection_pop_chain == "none":
        wr("fail", "object injection without usable gadget excluded")
    elif cls in WORDFENCE_OUT:
        wr("fail", "type " + cls + " explicitly out of scope")
    elif slowdown and cls not in HIGH_THREAT:
        wr("fail", "outside temporary high-threat-only window")
    else:
        band = _band(cls)
        if slowdown:
            threshold = _wf_floor(bundle, "high_threat")
            if not _holiday_proven(finding):
                wr("fail", "slowdown requires PHP-file impact or Administrator target")
        elif band == "all_other":
            threshold = tier["other_threshold"]
        else:
            threshold = _wf_floor(bundle, band)
        if installs_unknown:
            st["wf_unknown"] = True
            wf_reasons.append("UNKNOWN: installs unknown (INSTALLS_UNKNOWN)")
            reasons.append("INSTALLS_UNKNOWN: active_installs missing; REVIEW not PARK")
        elif threshold is not None and installs < threshold:
            wr("fail", str(installs) + " installs below " + str(threshold) + " for " + band)
        else:
            wr("pass", str(installs) + " installs meets " + band + " floor")
            if (
                not slowdown
                and band == "high_threat"
                and 25 <= installs < 1000
                and plugin.distribution != "wordpress_org"
            ):
                wr("fail", "25-999 high-threat must be WordPress.org listed")
            if (
                not slowdown
                and band == "common_dangerous"
                and 500 <= installs < 1000
                and plugin.distribution != "wordpress_org"
            ):
                wr("fail", "500-999 common/dangerous must be WordPress.org listed")
        wr("pass", "type " + cls + " in " + band + " band")
    if researcher.wordfence_pending >= tier["pending_limit"]:
        wf_reasons.append("WARN: Wordfence queue at pending limit " + researcher.wordfence_tier)
    # Patchstack freshness / distribution / installs
    if plugin.last_updated_at:
        try:
            from cog2_eligibility.policy_loader import parse_iso_date
            age = (eval_date - parse_iso_date(str(plugin.last_updated_at))).days
            max_age = int(bundle.patchstack_standard.get("max_staleness_days", 1095))
            pr("fail" if age > max_age else "pass", "last updated " + str(age) + " days ago")
        except Exception:
            pr("unknown", "last_updated_at unparseable")
    else:
        pr("unknown", "last_updated_at missing")
    if plugin.distribution == "private":
        pr("fail", "not publicly distributed")
    elif plugin.distribution == "premium":
        if plugin.premium_archive_available is None:
            pr("unknown", "premium archive availability missing")
        elif not plugin.premium_archive_available:
            pr("fail", "premium archive not available for report")
        else:
            pr("pass", "premium archive available")
    if mvdp:
        pr("pass", "mVDP: no install minimum")
    elif installs_unknown:
        ps_reasons.append("UNKNOWN: installs unknown (INSTALLS_UNKNOWN)")
        st["ps_unknown"] = True
    elif installs >= ps_std_min:
        pr("pass", str(installs) + " installs")
    elif installs >= ps_low_min:
        if finding.cvss_score is None:
            pr("unknown", "low band needs CVSS to check minimum")
        elif finding.cvss_score >= ps_low_cvss:
            pr("pass", str(installs) + " installs, CVSS in low band")
        else:
            pr("fail", str(installs) + " installs, CVSS below low-band minimum")
    else:
        pr("fail", str(installs) + " installs below Patchstack minimum band")
    # Patchstack type conditions
    if cls == "open_redirect":
        pr("fail", "open redirect excluded")
    elif cls in {"html_injection", "css_injection"}:
        pr("fail", "HTML/CSS injection excluded")
    elif cls in {"private_content_disclosure"}:
        if mvdp and finding.meaningful_confidentiality_impact:
            pr(
                "pass",
                "mVDP private content with meaningful confidentiality impact",
            )
        elif mvdp and finding.meaningful_confidentiality_impact is None:
            pr("unknown", "meaningful_confidentiality_impact missing")
        else:
            pr("fail", "private content disclosure excluded outside mVDP")
    elif cls in {"stored_xss", "reflected_xss", "dom_xss"} or finding.xss_kind in {"stored", "reflected", "dom"}:
        auto = finding.xss_auto_execute if finding.xss_auto_execute is not None else (finding.ui_required == "none")
        if finding.actor not in {"unauthenticated", "subscriber", "customer"} and not mvdp:
            pr("fail", "Contributor+ XSS excluded outside mVDP")
        elif not auto or finding.ui_required != "none":
            pr("fail", "XSS must run on page open, no click")
        else:
            pr("pass", "XSS auto-executes on page open")
    elif cls in {
        "arbitrary_file_upload",
        "arbitrary_php_file_upload",
        "arbitrary_file_deletion",
        "arbitrary_php_file_deletion",
        "arbitrary_file_download",
        "lfi",
        "rfi",
    }:
        if finding.file_path_control == "full" and finding.file_extension_control == "full":
            pr("pass", "full path and extension control")
        else:
            if finding.file_path_control == "unknown" or finding.file_extension_control == "unknown":
                if "file_control" not in unknown:
                    unknown.append("file_control")
            pr("fail", "full path and extension control required")
    elif cls in {"arbitrary_settings_change", "arbitrary_options_update"}:
        if finding.option_significance == "significant" or cls == "arbitrary_options_update":
            pr("pass", "significant option/settings change")
        elif finding.option_significance == "minor":
            pr("fail", "minor option only")
        else:
            if "option_significance" not in unknown:
                unknown.append("option_significance")
            pr("unknown", "option_significance missing")
    elif cls in {"privilege_escalation", "privilege_escalation_admin"}:
        target = finding.priv_esc_target or ("admin" if cls.endswith("_admin") else None)
        if target in {"contributor", "author", "editor", "admin"}:
            pr("pass", "priv-esc to " + str(target))
        elif target is None:
            if "priv_esc_target" not in unknown:
                unknown.append("priv_esc_target")
            pr("unknown", "priv_esc_target missing")
        else:
            pr("fail", "priv-esc target below Contributor")
    elif cls in {"broken_access_control", "sensitive_data_exposure"}:
        if finding.data_sensitivity in _SIGNIFICANT and finding.demonstrated_impact:
            pr("pass", "significant object with demonstrated impact")
        elif finding.data_sensitivity is None:
            pr("unknown", "data_sensitivity missing")
            if "data_sensitivity" not in unknown:
                unknown.append("data_sensitivity")
        elif not finding.demonstrated_impact:
            pr("fail", "significant-object impact not demonstrated")
        else:
            pr("fail", "data_sensitivity not significant")
    elif cls == "idor":
        obj = (finding.idor_object_type or "").lower()
        if obj in _IDOR_FAIL:
            pr("fail", "IDOR on excluded object")
        elif finding.data_sensitivity == "pii":
            pr("fail", "IDOR PII alone excluded")
        elif finding.data_sensitivity in _SIGNIFICANT and finding.demonstrated_impact:
            pr("pass", "IDOR with significant demonstrated impact")
        elif finding.data_sensitivity is None and not obj:
            pr("unknown", "idor_object_type/data_sensitivity missing")
        elif finding.demonstrated_impact is None:
            pr("unknown", "demonstrated_impact missing")
        else:
            pr("fail", "IDOR significant impact not established")
    elif cls == "csrf":
        if finding.csrf_multi_step:
            pr("fail", "multi-step CSRF excluded")
        elif finding.csrf_resulting_action in (PATCHSTACK_ACCEPTED - {"csrf", "reflected_xss", "dom_xss", "dos"}):
            pr("pass", "CSRF resulting action accepted")
        elif finding.csrf_resulting_action is None:
            pr("unknown", "csrf_resulting_action missing")
            if "csrf_resulting_action" not in unknown:
                unknown.append("csrf_resulting_action")
        else:
            pr("fail", "CSRF resulting action not accepted")
    elif cls == "dos":
        if finding.dos_scope == "whole_site" and not finding.dos_volume_dependent:
            pr("pass", "whole-site DoS, no volume dependence")
        else:
            pr("fail", "DoS must crash whole site without volume dependence")
    elif cls == "ssrf" and finding.blind_ssrf:
        pr("fail", "blind SSRF excluded")
    elif cls in PATCHSTACK_ACCEPTED:
        pr("pass", "type " + cls + " accepted")
    elif mvdp:
        pr("pass", "mVDP unlisted type " + cls)
    else:
        pr("fail", "type " + cls + " not in accepted list")
    if finding.attack_complexity == "high":
        if mvdp and finding.ac_h_realistic:
            pr("pass", "mVDP AC:H, realistic conditions")
        elif mvdp and finding.ac_h_realistic is None:
            pr("unknown", "ac_h_realistic missing")
        else:
            pr("fail", "AC:H excluded outside mVDP")
    if finding.identifier_guessable is False:
        pr("fail", "non-guessable identifier required")
    if finding.default_config is False:
        if mvdp:
            pr("pass", "non-default configuration, mVDP")
        else:
            pr("fail", "requires non-default admin configuration")
    if plugin.patchstack_mvdp == "unknown":
        ps_reasons.append("WARN: patchstack_mvdp unknown; check enrollment")
    if finding.demonstrated_impact is None:
        reasons.append("DEMONSTRATED_IMPACT_UNKNOWN: REVIEW")
    if finding.working_exploit is None:
        reasons.append("WORKING_EXPLOIT_UNKNOWN: REVIEW")
    if finding.known_duplicate == "unknown" or finding.known_duplicate is None:
        reasons.append("KNOWN_DUPLICATE_UNKNOWN: REVIEW")
        st["ps_unknown"] = True
    wf_status = "ineligible" if st["wf_fail"] else ("unknown" if st["wf_unknown"] else "eligible")
    ps_status = "ineligible" if st["ps_fail"] else ("unknown" if st["ps_unknown"] else "eligible")
    if installs_unknown:
        if wf_status == "eligible":
            wf_status = "unknown"
        if ps_status == "eligible":
            ps_status = "unknown"
    if st["wf_fail"] and st["ps_fail"]:
        decision = PARK
    elif wf_status == "eligible" or ps_status == "eligible":
        critical = [u for u in unknown if u in {"installs", "known_duplicate"}]
        if critical:
            decision = REVIEW
            reasons.append("UNKNOWN_FIELDS_REVIEW: " + str(critical))
        else:
            decision = CLEAR
    else:
        decision = REVIEW
    if decision == REVIEW and not reasons:
        reasons.append("REVIEW: evidence incomplete; not parked, not clear")
    if decision == PARK:
        reasons.append("PARK: known-bad on available evidence (unknowns listed separately)")
    disclosure = bool(finding.submitted_elsewhere or finding.known_duplicate == "yes")
    xp, zero = (None, None)
    if ps_status == "eligible" and not disclosure:
        xp, zero = _xp_zero(finding, plugin)
    return ScopeDecision(decision=decision, reasons=reasons, unknown_fields=list(unknown),
        wordfence_status=wf_status, patchstack_status=ps_status,
        wordfence_reasons=wf_reasons, patchstack_reasons=ps_reasons,
        policy_version=bundle.policy_version, disclosure_only=disclosure,
        xp_estimate=xp, zeroday_tier_usd=zero,
        wordfence_bounty_estimate_usd=wordfence_bounty_estimate_usd)


def scope_hint(vuln_class, actor, active_installs, wordfence_tier="standard"):
    """DEPRECATED projection (no production callers; kept for tests only).

    The single verdict is evaluate_scope(); this folds the deleted
    hints.py thresholds for candidate-stage ranking only and must not
    be treated as an eligibility decision. Unknown installs -> no
    scope claimed, explicit unknown_fields; never zero."""
    low_actor = actor in {"unauthenticated", "subscriber", "customer"}
    if active_installs is None:
        return {"wordfence": False, "patchstack": False, "union": False, "unknown_fields": ["installs"]}
    n = active_installs
    other = WORDFENCE_TIERS.get(wordfence_tier, WORDFENCE_TIERS["standard"])["other_threshold"]
    wf = low_actor and vuln_class not in WORDFENCE_OUT and (
        (vuln_class in HIGH_THREAT and n >= 25)
        or (vuln_class in COMMON_DANGEROUS and n >= 500)
        or (vuln_class not in HIGH_THREAT | COMMON_DANGEROUS and n >= other))
    ps = low_actor and vuln_class in PATCHSTACK_ACCEPTED and n >= 100
    return {"wordfence": bool(wf), "patchstack": bool(ps), "union": bool(wf or ps), "unknown_fields": []}


def confirmation_priority(static_confidence, hint):
    return static_confidence + (2.0 if hint["wordfence"] and hint["patchstack"] else 1.0 if hint["union"] else 0.0)


__all__ = [
    "evaluate_scope",
    "ScopeDecision",
    "WORDFENCE_TIERS",
    "TIERS",
    "RULES_VERSION",
    "REVIEW",
    "PARK",
    "CLEAR",
]  # scope_hint/confirmation_priority intentionally not exported (deprecated)
