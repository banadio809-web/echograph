"""Tests for the Wordfence submission template builder/validator."""

from __future__ import annotations

from cog6_export.scope_engine.wordfence_submission import build_wordfence_submission


def _valid_candidate(**overrides):
    base = {
        "plugin_slug": "demo-plugin",
        "plugin_name": "Demo Plugin",
        "plugin_version": "1.0.0",
        "vuln_class": "rce",
        "actor": "subscriber",
        "description": "Subscriber can trigger RCE through an unprotected handler.",
        "impact_statement": "Subscriber users can execute arbitrary PHP code.",
        "references": ["https://example.com/advisory"],
        "code_references": ["https://github.com/example/demo/blob/main/demo.php#L10"],
        "poc_type": "PHP",
        "poc": "1. Login as subscriber\n2. POST to the vulnerable endpoint",
        "video_demo": "demo.mp4",
        "environment": "WordPress 6.8.3, PHP 8.3, MariaDB 11",
        "tested_step_by_step": True,
        "ai_used": True,
        "ai_used_disclosed": True,
        "agree_release": True,
    }
    base.update(overrides)
    return base


def test_build_and_validate_minimal_complete_submission():
    payload = build_wordfence_submission(_valid_candidate())
    assert payload.validate() == []
    assert payload.vulnerability_type == "Remote Code Execution (RCE)"
    assert payload.authentication_level == "Subscriber"
    assert payload.affected_versions == "<= 1.0.0"
    d = payload.to_dict()
    assert d["validation_errors"] == []
    assert d["cwe"].startswith("CWE-94")


def test_missing_video_and_poc_are_required():
    payload = build_wordfence_submission(_valid_candidate(video_demo="", poc=""))
    errors = payload.validate()
    assert any("video demonstration" in e for e in errors)
    assert any("proof of concept" in e for e in errors)


def test_impact_too_long_is_rejected():
    payload = build_wordfence_submission(_valid_candidate(impact_statement="x" * 201))
    assert any("<= 200" in e for e in payload.validate())


def test_reference_must_be_url():
    payload = build_wordfence_submission(_valid_candidate(references=["not-a-url"]))
    assert any("reference must be a URL" in e for e in payload.validate())


def test_invalid_poc_type_rejected():
    payload = build_wordfence_submission(_valid_candidate(poc_type="Bash"))
    assert any("poc_type" in e for e in payload.validate())


def test_ai_disclosure_required_when_ai_used():
    payload = build_wordfence_submission(_valid_candidate(ai_used=True, ai_used_disclosed=False))
    assert any("AI use" in e for e in payload.validate())


def test_missing_agreement_rejected():
    payload = build_wordfence_submission(_valid_candidate(agree_release=False))
    assert any("agree" in e.lower() for e in payload.validate())
