"""Tests for Patchstack submission template / validator / evidence zip."""

from __future__ import annotations

import zipfile

from cog6_export.scope_engine.patchstack_submission import (
    PatchstackSubmission,
    build_patchstack_submission,
    make_evidence_zip,
)


def _valid(**overrides):
    base = {
        "component_type": "WordPress plugin",
        "component_name": "Demo Plugin",
        "component_slug": "demo-plugin",
        "component_link": "https://wordpress.org/plugins/demo-plugin/",
        "affected_versions": "<= 1.0.0",
        "prerequisite": "Subscriber",
        "owasp_class": "A3: Injection",
        "owasp_type": "Cross Site Scripting (XSS)",
        "description": "Subscriber can store XSS via the demo endpoint.",
        "how_to_reproduce": "1. Login as subscriber\n2. Submit the payload",
        "attachments": [{"name": "poc.zip", "size": 1024}],
    }
    base.update(overrides)
    return PatchstackSubmission(**base)


def test_valid_submission_passes():
    assert _valid().validate() == []


def test_prerequisite_limited_to_unauth_subscriber_customer():
    assert _valid(prerequisite="Administrator").validate()
    assert _valid(prerequisite="Editor").validate()
    assert _valid(prerequisite="Unauthenticated").validate() == []


def test_textarea_limits():
    assert _valid(description="x" * 10001).validate()
    assert _valid(how_to_reproduce="x" * 50001).validate()


def test_attachment_rules():
    assert _valid(attachments=[{"name": "a.txt", "size": 1}] * 6).validate()
    assert _valid(attachments=[{"name": "evil.exe", "size": 1}]).validate()
    assert _valid(attachments=[{"name": "big.zip", "size": 101 * 1024 * 1024}]).validate()


def test_build_maps_candidate_fields():
    cand = {
        "plugin_slug": "demo-plugin",
        "plugin_name": "Demo Plugin",
        "plugin_version": "1.2.3",
        "vuln_class": "stored_xss",
        "actor": "subscriber",
        "description": "d",
        "how_to_reproduce": "r",
    }
    sub = build_patchstack_submission(cand)
    assert sub.component_slug == "demo-plugin"
    assert sub.affected_versions == "<= 1.2.3"
    assert sub.prerequisite == "Subscriber"
    assert sub.owasp_class == "A3: Injection"
    assert sub.owasp_type == "Cross Site Scripting (XSS)"


def test_evidence_zip(tmp_path):
    out = make_evidence_zip(tmp_path / "evidence.zip", {
        "callback.php": "<?php echo 'poc';",
        "notes.md": "steps",
    })
    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
    assert "callback.php" in names
    assert "notes.md" in names
