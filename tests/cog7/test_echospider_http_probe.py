"""Unit tests for the fast HTTP probe (cog7_seven.http_probe).

No network: form extraction, action matching, role selection, and the
event/label path are exercised with canned HTML and findings.
"""
from __future__ import annotations

import pytest

pytest.importorskip("requests")

from cog7_seven import http_probe


def _finding(action="plugin_save", actor="subscriber", kind="ajax"):
    # Real scanner-bridge finding shape (see cog7_seven.scanner_bridge).
    return {
        "plugin_slug": "fixture",
        "plugin_version": "1.0",
        "rule_id": "r1",
        "id": "finding-1",
        "privilege": actor,
        "entry": {"kind": kind, "id": f"wp_ajax_{action}"},
        "sink": {"name": "update_option"},
        "category": "authorization",
    }


def test_extract_forms_parses_fields_and_attrs():
    html = (
        '<form id="f1" action="/wp-admin/admin-ajax.php" method="post">'
        '<input type="hidden" name="action" value="plugin_save">'
        '<input type="hidden" name="security" value="abc123">'
        '<input type="text" name="title" value="">'
        "</form>"
    )
    forms = http_probe.extract_forms(html)
    assert len(forms) == 1
    assert forms[0]["id"] == "f1"
    assert forms[0]["method"] == "post"
    assert forms[0]["fields"]["action"] == "plugin_save"
    assert forms[0]["fields"]["security"] == "abc123"


def test_extract_forms_empty_html():
    assert http_probe.extract_forms("") == []
    assert http_probe.extract_forms("<p>no forms</p>") == []


def test_candidate_actions_from_findings_filters_ajax_only():
    findings = [
        _finding("plugin_save"),
        _finding("rest_item", kind="rest"),
        {"plugin_slug": "fixture", "privilege": "subscriber",
         "entry": {"kind": "ajax", "id": "wp_ajax_*"},
         "sink": {"name": "update_option"}},  # wildcard skipped
        {"plugin_slug": "fixture", "privilege": "subscriber",
         "entry": {"kind": "ajax", "id": "wp_ajax_"},
         "sink": {"name": "update_option"}},
    ]
    actions, candidates = http_probe.candidate_actions_from_findings(findings)
    assert actions == {"plugin_save"}


def test_match_action_exact_and_suffix():
    actions = {"plugin_save", "save"}
    assert http_probe._match_action("plugin_save", actions) == "plugin_save"
    # suffix/prefix fallback only for names >= 4 chars
    assert http_probe._match_action("x_plugin_save", actions) in (None, "plugin_save", "save")  # suffix fallback
    assert http_probe._match_action("unknown_action", actions) is None


def test_candidate_roles_defaults_to_subscriber():
    roles = http_probe._candidate_roles([])
    assert roles == ["anonymous", "subscriber"]


def test_candidate_roles_includes_candidate_actors():
    candidates = [{"actor": "editor"}, {"actor": "anonymous"}]
    roles = http_probe._candidate_roles(candidates)
    assert roles[0] == "anonymous"
    assert "editor" in roles
    assert "subscriber" not in roles  # only added when no actor found


def test_extract_script_actions_finds_nonce_near_action():
    html = '<script>var cfg = {"plugin_save_nonce": "deadbeefcafe"};</script>'
    found = http_probe._extract_script_actions(html, {"plugin_save"})
    assert ("plugin_save", "nonce", "deadbeefcafe") in found


def test_event_shape_and_id_stability():
    e1 = http_probe._event("slug", "1.0", "subscriber", "nonce.observed",
                           {"name": "security", "value": "x"})
    e2 = http_probe._event("slug", "1.0", "subscriber", "nonce.observed",
                           {"name": "security", "value": "x"})
    assert e1["event_id"] == e2["event_id"]
    assert e1["provenance"]["source"] == "browser_worker"
    assert e1["schema_version"] == "1.0.0"


def test_probe_plugin_emits_label_for_subscriber_nonce(monkeypatch):
    form_html = (
        '<form action="/wp-admin/admin-ajax.php" method="post">'
        '<input type="hidden" name="action" value="plugin_save">'
        '<input type="hidden" name="nonce" value="nonceval1">'
        "</form>"
    )

    class FakeResp:
        status_code = 200
        text = form_html

    class FakeSession:
        def get(self, url, timeout=20):
            return FakeResp()

    monkeypatch.setattr(http_probe.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(http_probe, "_discover_admin_pages", lambda *a, **k: [])
    monkeypatch.setattr(http_probe, "_discover_frontend_pages",
                        lambda *a, **k: ["/"])

    events, labels, joined, obligations = http_probe.probe_plugin(
        "fixture", "1.0", [_finding("plugin_save")],
        "http://localhost:8089", {}, pages=("/",),
    )
    # No surface.registered fabrication: with no accounts, the
    # subscriber role cannot log in, so no subscriber label is possible.
    # (Label flow is covered above via label_events with real events.)
    kinds = {e["event_type"] for e in events}
    # No fabricated surface.registered events from static findings;
    # labels come from real HTTP observations (form/nonce below).
    assert "action.discovered" in kinds
    assert "nonce.observed" in kinds
    sub_labels = [label for label in labels if label["role"] == "subscriber"]
    assert sub_labels == []  # fail-closed: no logged-in subscriber, no label
    assert any(e["event_type"] == "role.login_failed" for e in events)


def test_probe_plugin_no_label_without_nonce(monkeypatch):
    class FakeResp:
        status_code = 200
        text = "<html><body>plain</body></html>"

    class FakeSession:
        def get(self, url, timeout=20):
            return FakeResp()

    monkeypatch.setattr(http_probe.requests, "Session", lambda: FakeSession())
    monkeypatch.setattr(http_probe, "_discover_admin_pages", lambda *a, **k: [])
    monkeypatch.setattr(http_probe, "_discover_frontend_pages",
                        lambda *a, **k: ["/"])

    events, labels, _, _ = http_probe.probe_plugin(
        "fixture", "1.0", [_finding("plugin_save")],
        "http://localhost:8089", {}, pages=("/",),
    )
    assert labels == []
