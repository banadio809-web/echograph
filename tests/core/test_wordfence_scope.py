"""Wordfence scope behavior via the canonical S1 gate.

S1 deleted the dict-based wordfence_policy.py/patchstack_policy.py
evaluators; gate.py:evaluate_scope is the one eligibility decision.
These tests pin the Wordfence verdicts the deleted evaluator encoded
(thresholds, out-of-scope classes, CVSS floor, holiday slow-down) as
regression coverage on the gate, using per-program status: a finding
counts as Wordfence-eligible only when wordfence_status == "eligible".
Researcher throttle/ban rules live in cog6_export.workflow
(ProgramLimits + check_circuit_breaker), covered by test_cog6.py.
"""
from __future__ import annotations

from datetime import date

from cog6_export.scope_engine import Finding, Plugin, Researcher, evaluate_scope
from cog6_export.scope_engine.gate import _bundle

NORMAL_DATE = date(2026, 6, 1)
_NORMAL_BUNDLE = _bundle(as_of=NORMAL_DATE)
SLOWDOWN_DATE = date(2026, 12, 28)
_SLOWDOWN_BUNDLE = _bundle(as_of=SLOWDOWN_DATE)

# class aliases: old dict contract -> canonical gate class names.
_CLS_MAP = {
    "remote_code_execution": "rce",
    "sql_injection": "sqli",
    "sensitive_information_disclosure": "sensitive_information_disclosure",
}


def _eval(candidate, today=NORMAL_DATE):
    bundle = _SLOWDOWN_BUNDLE if today == SLOWDOWN_DATE else _NORMAL_BUNDLE
    raw = candidate.get("vuln_class", "rce")
    cls = _CLS_MAP.get(raw, raw)
    actor = candidate.get("actor", "subscriber")
    if actor == "anonymous":
        actor = "unauthenticated"
    fkw = {}
    if cls == "stored_xss":
        fkw.update(xss_kind="stored", xss_auto_execute=True, ui_required="none")
    if "higher_impact" in candidate:
        fkw["leverage_to_higher_impact"] = bool(candidate["higher_impact"])
    if candidate.get("requires_admin_grant"):
        fkw["custom_role_admin_granted"] = True
    finding = Finding(
        vuln_class=cls,
        actor=actor,
        cvss_score=candidate.get("cvss"),
        known_duplicate="no",
        demonstrated_impact=True,
        working_exploit=True,
        **fkw,
    )
    plugin = Plugin(
        active_installs=candidate.get("active_installs"),
        tested_version_is_latest=True,
        patchstack_mvdp="no",
        last_updated_at="2026-01-01",
        distribution="wordpress_org" if candidate.get("is_wp_org_listed") else "other_public",
        is_core=bool(candidate.get("is_core")),
    )
    tier = candidate.get("researcher_tier", "standard")
    if tier == "new":
        tier = "standard"
    researcher = Researcher(wordfence_tier=tier)
    decision = evaluate_scope(finding, plugin, researcher, policy_bundle=bundle, as_of=today)
    return {
        "eligible": decision.wordfence_status == "eligible",
        "wordfence_status": decision.wordfence_status,
        "reasons": decision.wordfence_reasons,
        "decision": decision.decision,
    }


def _base(**overrides):
    base = {
        "vuln_class": "remote_code_execution",
        "actor": "subscriber",
        "active_installs": 50000,
        "cvss": 8.0,
        "is_wp_org_listed": True,
        "researcher_tier": "standard",
    }
    base.update(overrides)
    return base


def test_high_threat_accepts_25_installs_wp_org():
    # high-threat floor is 25 installs (JSON install_floors)
    d = _eval(_base(active_installs=25, is_wp_org_listed=True))
    assert d["eligible"] is True


def test_high_threat_under_1000_requires_wp_org():
    d = _eval(_base(active_installs=500, is_wp_org_listed=False))
    assert d["eligible"] is False
    assert any("WordPress.org" in r for r in d["reasons"])


def test_common_dangerous_stored_xss_500_is_in_scope():
    d = _eval(_base(
        vuln_class="stored_xss", active_installs=500, is_wp_org_listed=True,
    ))
    assert d["eligible"] is True


def test_reflected_xss_is_out_of_scope():
    d = _eval(_base(vuln_class="reflected_xss"))
    assert d["eligible"] is False
    assert any("reflected_xss" in r for r in d["reasons"])


def test_csrf_and_missing_authorization_out_of_scope():
    for v in ("csrf", "missing_authorization", "idor", "ssrf", "open_redirect"):
        d = _eval(_base(vuln_class=v))
        assert d["eligible"] is False, v


def test_contributor_and_editor_out_of_scope():
    assert _eval(_base(actor="contributor"))["eligible"] is False
    assert _eval(_base(actor="editor"))["eligible"] is False


def test_general_class_needs_50k_for_standard():
    low = _eval(_base(
        vuln_class="sensitive_information_disclosure", active_installs=49999,
    ))
    assert low["eligible"] is False
    high = _eval(_base(
        vuln_class="sensitive_information_disclosure", active_installs=50000,
    ))
    assert high["eligible"] is True


def test_resourceful_tier_lowers_threshold_to_10k():
    d = _eval(_base(
        vuln_class="sensitive_information_disclosure",
        active_installs=10000, researcher_tier="resourceful",
    ))
    assert d["eligible"] is True


def test_1337_tier_lowers_threshold_to_500():
    d = _eval(_base(
        vuln_class="sensitive_information_disclosure",
        active_installs=500, researcher_tier="1337", is_wp_org_listed=True,
    ))
    assert d["eligible"] is True


def test_admin_grant_is_out_of_scope():
    # is_core gate coverage lives in gate XP multipliers; the admin-grant
    # exclusion is pinned here via the gate's custom-role grant flag.
    assert _eval(_base(requires_admin_grant=True))["eligible"] is False


def test_low_cvss_without_higher_impact_is_out():
    d = _eval(_base(vuln_class="sql_injection", cvss=3.5, active_installs=500))
    assert d["eligible"] is False
    assert any("CVSS below 4.0" in r for r in d["reasons"])


def test_holiday_slowdown_scope():
    # High threat with 1000 installs passes (slowdown JSON floor)
    ok = _eval(_base(active_installs=1000), today=SLOWDOWN_DATE)
    assert ok["eligible"] is True
    # High threat under 1000 installs out
    low = _eval(_base(active_installs=500), today=SLOWDOWN_DATE)
    assert low["eligible"] is False
    assert any("1000" in r for r in low["reasons"])
    # Non high-threat class out even at high installs
    xss = _eval(_base(vuln_class="stored_xss", active_installs=50000), today=SLOWDOWN_DATE)
    assert xss["eligible"] is False
    assert any("high-threat-only" in r or "high_threat" in r for r in xss["reasons"])