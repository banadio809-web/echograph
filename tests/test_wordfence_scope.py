"""Tests for the Wordfence scope policy evaluator."""

from __future__ import annotations

from datetime import date
from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence

NORMAL_DATE = date(2026, 6, 1)


def _eval(candidate):
    return evaluate_wordfence(candidate, today=NORMAL_DATE)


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
    d = _eval(_base(active_installs=25, is_wp_org_listed=True))
    assert d["eligible"] is True


def test_high_threat_under_1000_requires_wp_org():
    d = _eval(_base(active_installs=500, is_wp_org_listed=False))
    assert d["eligible"] is False
    assert any(r["code"] == "not_wp_org_25_999" for r in d["reasons"])


def test_common_dangerous_stored_xss_500_is_in_scope():
    d = _eval(_base(
        vuln_class="stored_xss", active_installs=500, is_wp_org_listed=True,
    ))
    assert d["eligible"] is True


def test_reflected_xss_is_out_of_scope():
    d = _eval(_base(vuln_class="reflected_xss"))
    assert d["eligible"] is False
    assert any("reflected_xss" in r["detail"] for r in d["reasons"])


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


def test_core_and_admin_grant_are_out_of_scope():
    assert _eval(_base(is_core=True))["eligible"] is False
    assert _eval(_base(requires_admin_grant=True))["eligible"] is False


def test_low_cvss_without_higher_impact_is_out():
    d = _eval(_base(vuln_class="sql_injection", cvss=3.5, active_installs=500))
    assert d["eligible"] is False
    assert any(r["code"] == "low_cvss" for r in d["reasons"])


def test_researcher_pending_limits():
    from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence_researcher
    state = {
        "researcher_tier": "standard",
        "pending_total": 10,
        "pending_in_scope": 10,
    }
    result = evaluate_wordfence_researcher(state)
    assert result["can_submit"] is False
    codes = {r["code"] for r in result["reasons"]}
    assert "pending_in_scope_limit" in codes

    new_state = {"researcher_tier": "new", "pending_total": 15, "pending_in_scope": 9}
    assert evaluate_wordfence_researcher(new_state)["can_submit"] is False


def test_researcher_throttle_and_ai_bans():
    from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence_researcher
    r = evaluate_wordfence_researcher({"researcher_tier": "standard", "false_positives_7d": 5})
    assert r["throttle_days"] == 7
    r = evaluate_wordfence_researcher({"researcher_tier": "standard", "false_positives_14d": 10})
    assert r["throttle_days"] == 14
    r = evaluate_wordfence_researcher({"researcher_tier": "standard", "ai_hallucinated_30d": 2})
    assert r["throttle_days"] == 30
    r = evaluate_wordfence_researcher({"researcher_tier": "standard", "ai_hallucinated_30d": 4})
    assert r["banned"] is True
    assert r["can_submit"] is False


def test_researcher_self_submission_and_exclusivity_blocked():
    from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence_researcher
    assert evaluate_wordfence_researcher({"self_submission": True})["can_submit"] is False
    assert evaluate_wordfence_researcher({"already_submitted_elsewhere": True})["can_submit"] is False


def test_submission_release_attestations():
    from cog6_export.scope_engine.wordfence_policy import evaluate_wordfence_researcher
    assert evaluate_wordfence_researcher({"registered_authenticated": False})["can_submit"] is False
    assert evaluate_wordfence_researcher({"company_conducts_disclosure": False})["can_submit"] is False
    assert evaluate_wordfence_researcher({"sole_author": False})["can_submit"] is False
    assert evaluate_wordfence_researcher({"rights_granted_elsewhere": True})["can_submit"] is False
    assert evaluate_wordfence_researcher({"pending_litigation": True})["can_submit"] is False
    assert evaluate_wordfence_researcher({"sanctions_clear": False})["can_submit"] is False
    assert evaluate_wordfence_researcher({"ai_used": True, "ai_used_disclosed": False})["can_submit"] is False


def test_holiday_slowdown_scope():
    from datetime import date
    slowdown_day = date(2026, 12, 28)
    # High threat with 1000 installs passes
    ok = evaluate_wordfence(_base(active_installs=1000), today=slowdown_day)
    assert ok["eligible"] is True
    assert ok["holiday_slowdown"] is True
    # High threat under 1000 installs out
    low = evaluate_wordfence(_base(active_installs=500), today=slowdown_day)
    assert low["eligible"] is False
    assert any(r["code"] == "slowdown_installs" for r in low["reasons"])
    # Non high-threat class out even at high installs
    xss = evaluate_wordfence(_base(vuln_class="stored_xss", active_installs=50000), today=slowdown_day)
    assert xss["eligible"] is False
    assert any(r["code"] == "slowdown_class" for r in xss["reasons"])
