"""Phase 0-2 EchoSpider contract, event, and labeler tests."""

from __future__ import annotations

import json

from cog7_seven.contract import unseal
from cog7_seven.echospider import (
    label_events,
    load_events,
    state_fingerprint,
    summarize_events,
    validate_events,
)


def _event(event_type, role, data, event_id="e1"):
    return {
        "schema_version": "1.0.0",
        "event_id": event_id,
        "event_type": event_type,
        "plugin_slug": "echospider-fixture",
        "plugin_version": "1.0.0",
        "role": role,
        "observed_at": "2026-12-28T00:00:00Z",
        "provenance": {"source": "browser_worker"},
        "data": data,
    }


def test_state_fingerprint_is_stable():
    a = state_fingerprint("/", "subscriber", "abc123", [])
    b = state_fingerprint("/", "subscriber", "abc123", [])
    c = state_fingerprint("/", "administrator", "abc123", [])
    assert a == b
    assert a != c
    assert len(a) == 32


def test_event_validation_accepts_fixture_and_rejects_bad_event():
    good = _event("nonce.observed", "subscriber", {"name": "nonce", "value": "x"})
    assert validate_events([good])["valid"]
    bad = dict(good)
    bad["event_type"] = "nope"
    result = validate_events([bad])
    assert not result["valid"]
    assert any("unknown event_type" in e for e in result["errors"])


def test_role_validation_accepts_woocommerce_and_custom_roles():
    for role in ("customer", "shop_manager", "custom:editorial_manager"):
        event = _event("state.observed", role, {}, "role-" + role)
        assert validate_events([event])["valid"]
    invalid = _event("state.observed", "custom:bad role", {}, "bad-role")
    assert not validate_events([invalid])["valid"]


def test_label_detects_subscriber_visible_nonce_on_admin_action():
    events = [
        _event("surface.registered", "administrator",
               {"surface": "ajax_priv", "action": "echospider_admin_action"}, "s1"),
        _event("action.discovered", "subscriber", {
            "kind": "form_submit", "ajax_action": "echospider_admin_action",
            "nonce_fields": ["nonce"], "state_url": "http://localhost:8089/",
        }, "a1"),
        _event("nonce.observed", "subscriber", {
            "name": "nonce", "value": "abc123", "page_url": "http://localhost:8089/",
        }, "n1"),
    ]
    labels = label_events(events)
    assert len(labels) == 1
    label = labels[0]
    assert unseal(label)
    assert label["label"] == "subscriber_visible_nonce_on_admin_action"
    assert label["handler"] == "wp_ajax_echospider_admin_action"
    assert label["role"] == "subscriber"
    assert label["signal_level"] == "candidate"
    assert "n1" in label["evidence_event_ids"]


def test_admin_is_not_labeled_for_own_action():
    events = [
        _event("surface.registered", "administrator",
               {"surface": "ajax_priv", "action": "echospider_admin_action"}, "s1"),
        _event("action.discovered", "administrator", {
            "ajax_action": "echospider_admin_action", "nonce_fields": ["nonce"],
            "state_url": "http://localhost:8089/",
        }, "a1"),
        _event("nonce.observed", "administrator", {
            "name": "nonce", "value": "abc123", "page_url": "http://localhost:8089/",
        }, "n1"),
    ]
    assert label_events(events) == []


def test_summarize_events():
    events = [
        _event("state.observed", "anonymous", {}),
        _event("nonce.observed", "subscriber", {}),
    ]
    summary = summarize_events(events)
    assert summary["total"] == 2
    assert summary["by_type"]["state.observed"] == 1
    assert summary["by_role"]["subscriber"] == 1


def test_load_events_skips_bad_lines(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(json.dumps(_event("state.observed", "anonymous", {})) + "\nnot-json\n", encoding="utf-8")
    events = load_events(p)
    assert len(events) == 1


def test_join_labels_with_static_and_obligations():
    from cog7_seven.echospider_pipeline import join_labels_with_static, candidate_matches_label

    label = {
        "schema_version": "1.0.0", "record_type": "echospider_label",
        "label": "subscriber_visible_nonce_on_admin_action",
        "plugin_slug": "echospider-fixture", "plugin_version": "1.0.0",
        "role": "subscriber", "handler": "wp_ajax_echospider_admin_action",
        "ajax_action": "echospider_admin_action", "nonce_fields": ["nonce"],
        "state_url": "http://localhost:8089/", "signal_level": "candidate",
        "confidence": 0.8, "evidence_event_ids": ["a1", "n1"],
    }
    candidate = {
        "candidate_id": "cand-1",
        "entrypoint": {"kind": "ajax", "id": "wp_ajax_echospider_admin_action"},
        "evidence_refs": ["scanner:f1"],
    }
    assert candidate_matches_label(candidate, label)
    joined, obligations = join_labels_with_static([label], [candidate])
    assert len(joined) == 1
    assert joined[0]["static_candidate_id"] == "cand-1"
    assert joined[0]["signal_level"] == "candidate"
    assert len(obligations) == 1
    assert obligations[0]["status"] == "candidate_signal"
    assert obligations[0]["kind"] == "authorization"


def test_join_without_static_candidate_still_emits_obligation():
    from cog7_seven.echospider_pipeline import join_labels_with_static

    label = {
        "label": "subscriber_visible_nonce_on_admin_action",
        "plugin_slug": "p", "plugin_version": "1", "role": "subscriber",
        "handler": "wp_ajax_do_admin", "ajax_action": "do_admin",
        "nonce_fields": ["nonce"], "state_url": "/",
    }
    joined, obligations = join_labels_with_static([label], [])
    assert joined[0]["static_candidate_id"] == ""
    assert len(obligations) == 1
