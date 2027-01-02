"""Patchstack scope behavior via the canonical S1 gate.

S1 deleted patchstack_policy.py (dict evaluator); gate.py:evaluate_scope
is the one eligibility decision. These tests pin the Patchstack
verdicts the deleted evaluator encoded (install bands, CSRF impact,
XSS interaction, config-required, LFI control, shortcode/mVDP) as
regression coverage on the gate, using per-program status: a finding
counts as Patchstack-eligible only when patchstack_status == "eligible".
The XP formula (install/priv/type multipliers, conditions penalty) is
the gate's _xp_zero, balanced here to the same 13.2 case the deleted
patchstack_xp encoded (8.8 * 0.5 * 1 * 3).
"""
from __future__ import annotations

from datetime import date

from cog6_export.scope_engine import Finding, Plugin, Researcher, evaluate_scope
from cog6_export.scope_engine.gate import _bundle

_BUNDLE = _bundle(as_of=date(2026, 6, 1))

_CLS_MAP = {
    "rce": "rce",
    "remote_code_execution": "rce",
    "sql_injection": "sqli",
    " arbitrary_file_upload": "arbitrary_file_upload",
    "arbitrary_file_deletion": "arbitrary_file_deletion",
    "settings_change": "arbitrary_settings_change",
    "csrf": "csrf",
    "open_redirect": "open_redirect",
    "stored_xss": "stored_xss",
    "reflected_xss": "reflected_xss",
    "shortcode_execution": "shortcode_execution",
    "lfi": "lfi",
}


def _eval(candidate):
    raw = candidate.get("vuln_class", "rce")
    cls = _CLS_MAP.get(raw.strip(), raw.strip())
    actor = candidate.get("actor", "subscriber")
    if actor == "anonymous":
        actor = "unauthenticated"
    fkw = {}
    # XSS defaults mirroring the old dict contract: auto-executes on open
    # unless interaction explicitly required (xss_requires_interaction).
    if cls == "stored_xss":
        fkw.update(xss_kind="stored", xss_auto_execute=True, ui_required="none")
    if cls == "reflected_xss":
        fkw.update(xss_kind="reflected", xss_auto_execute=True, ui_required="none")
    if candidate.get("xss_requires_interaction"):
        fkw.update(xss_auto_execute=False, ui_required="click")
    if candidate.get("stored_xss") and cls != "stored_xss":
        fkw.setdefault("xss_kind", "stored")
    if "csrf_impact" in candidate:
        fkw["csrf_resulting_action"] = candidate["csrf_impact"]
        # old contract: only arbitrary_file_deletion/upload (and priv esc /
        # RCE / settings) impact counts; normalize near-misses to the
        # canonical accepted class names the gate checks.
        _impact_map = {"file_deletion": "arbitrary_file_deletion",
                       "file_upload": "arbitrary_file_upload"}
        if candidate["csrf_impact"] in _impact_map:
            fkw["csrf_resulting_action"] = _impact_map[candidate["csrf_impact"]]
    if "config_required" in candidate and candidate["config_required"]:
        fkw["default_config"] = False
    if candidate.get("csrf_multi_step"):
        fkw["csrf_multi_step"] = True
    if "lfi_full_path_control" in candidate:
        fkw["file_path_control"] = "full" if candidate["lfi_full_path_control"] else "partial"
    if "lfi_full_extension_control" in candidate:
        fkw["file_extension_control"] = "full" if candidate["lfi_full_extension_control"] else "partial"
    finding = Finding(
        vuln_class=cls,
        actor=actor,
        cvss_score=candidate.get("cvss"),
        known_duplicate="no",
        demonstrated_impact=True,
        working_exploit=True,
        **fkw,
    )
    mvdp = "yes" if candidate.get("is_mvdp") else "no"
    plugin = Plugin(
        active_installs=candidate.get("active_installs"),
        tested_version_is_latest=True,
        patchstack_mvdp=mvdp,
        last_updated_at="2026-01-01",
    )
    decision = evaluate_scope(finding, plugin, Researcher(), policy_bundle=_BUNDLE, as_of=date(2026, 6, 1))
    return {
        "eligible": decision.patchstack_status == "eligible",
        "patchstack_status": decision.patchstack_status,
        "reasons": decision.patchstack_reasons,
        "decision": decision.decision,
        "xp": decision.xp_estimate,
    }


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
    decision = _eval(_base(vuln_class="csrf", csrf_impact="settings_change"))
    assert decision["eligible"] is False
    assert any("CSRF" in r for r in decision["reasons"])


def test_csrf_with_allowed_file_deletion_impact_is_in_scope():
    decision = _eval(_base(vuln_class="csrf", csrf_impact="file_deletion"))
    assert decision["eligible"] is True


def test_open_redirect_is_always_out_of_scope():
    decision = _eval(_base(vuln_class="open_redirect"))
    assert decision["eligible"] is False
    assert any("open redirect" in r.lower() for r in decision["reasons"])


def test_contributor_stored_xss_is_out_of_scope():
    decision = _eval(_base(
        vuln_class="stored_xss", actor="contributor", stored_xss=True,
    ))
    assert decision["eligible"] is False
    assert any("Contributor" in r for r in decision["reasons"])


def test_xss_with_required_interaction_is_out_of_scope():
    decision = _eval(_base(
        vuln_class="reflected_xss", xss_requires_interaction=True,
    ))
    assert decision["eligible"] is False


def test_active_install_threshold():
    below = _eval(_base(active_installs=500, cvss=7.0))
    assert below["eligible"] is False
    assert any("CVSS below low-band" in r for r in below["reasons"])

    above = _eval(_base(active_installs=500, cvss=8.8))
    assert above["eligible"] is True


def test_config_required_is_out_of_scope():
    decision = _eval(_base(config_required=True))
    assert decision["eligible"] is False
    assert any("non-default" in r.lower() for r in decision["reasons"])


def test_lfi_requires_full_path_and_extension_control():
    decision = _eval(_base(
        vuln_class="lfi", lfi_full_path_control=False, lfi_full_extension_control=True,
    ))
    assert decision["eligible"] is False


def test_shortcode_contributor_is_out_even_mvdp():
    decision = _eval(_base(
        vuln_class="shortcode_execution", actor="contributor", is_mvdp=True,
    ))
    assert decision["eligible"] is False


def test_actor_restriction_rejects_editor():
    decision = _eval(_base(actor="editor"))
    assert decision["eligible"] is False


def test_xp_calculation_basic():
    # gate XP: 8.8 * 0.5 (1k installs) * 1 (subscriber) * 3 (rce) = 13.2
    decision = _eval(_base(active_installs=1000, cvss=8.8))
    assert decision["xp"] == 13.2