"""Tests for the Patchstack scope policy evaluator."""

from __future__ import annotations

from cog6_export.scope_engine.patchstack_policy import evaluate_scope, patchstack_xp


def _base(**overrides):
    base = {
        "vuln_class": "rce",
        "actor": "subscriber",
        "active_installs": 1000,
        "cvss": 8.0,
        "is_mvdp": False,
    }
    base.update(overrides)
    return base


def test_csrf_settings_change_only_is_out_of_scope():
    decision = evaluate_scope(_base(vuln_class="csrf", csrf_impact="settings_change"))
    assert decision["eligible"] is False
    codes = {r["code"] for r in decision["reasons"]}
    assert "csrf_impact" in codes
    assert "4.7" in decision["rule_refs"]


def test_csrf_with_allowed_file_deletion_impact_is_in_scope():
    decision = evaluate_scope(_base(vuln_class="csrf", csrf_impact="file_deletion"))
    assert decision["eligible"] is True


def test_open_redirect_is_always_out_of_scope():
    decision = evaluate_scope(_base(vuln_class="open_redirect"))
    assert decision["eligible"] is False
    assert any(r["rule"] == "4.9" for r in decision["reasons"])


def test_contributor_stored_xss_is_out_of_scope():
    decision = evaluate_scope(_base(
        vuln_class="stored_xss", actor="contributor", stored_xss=True,
    ))
    assert decision["eligible"] is False
    assert any(r["code"] == "stored_xss_contributor_plus" for r in decision["reasons"])


def test_xss_with_required_interaction_is_out_of_scope():
    decision = evaluate_scope(_base(
        vuln_class="reflected_xss", xss_requires_interaction=True,
    ))
    assert decision["eligible"] is False


def test_active_install_threshold():
    below = evaluate_scope(_base(active_installs=500, cvss=7.0))
    assert below["eligible"] is False
    assert any(r["code"] == "installs_100_999_cvss_below_8_5" for r in below["reasons"])

    above = evaluate_scope(_base(active_installs=500, cvss=8.8))
    assert above["eligible"] is True


def test_config_required_is_out_of_scope():
    decision = evaluate_scope(_base(config_required=True))
    assert decision["eligible"] is False
    assert any(r["rule"] == "4.1" for r in decision["reasons"])


def test_lfi_requires_full_path_and_extension_control():
    decision = evaluate_scope(_base(
        vuln_class="lfi", lfi_full_path_control=False, lfi_full_extension_control=True,
    ))
    assert decision["eligible"] is False


def test_shortcode_contributor_is_out_even_mvdp():
    decision = evaluate_scope(_base(
        vuln_class="shortcode_execution", actor="contributor", is_mvdp=True,
    ))
    assert decision["eligible"] is False


def test_actor_restriction_rejects_editor():
    decision = evaluate_scope(_base(actor="editor"))
    assert decision["eligible"] is False


def test_xp_calculation_basic():
    result = patchstack_xp(8.8, 1000, "subscriber", "rce")
    # 8.8 * 0.5 (1k installs) * 1 (subscriber) * 3 (rce) = 13.2
    assert result["xp"] == 13.2
