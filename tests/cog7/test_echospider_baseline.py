from cog7_seven.echospider import (
    attribute_events_to_baseline, label_events)


def event(event_type, role, data, event_id):
    return {
        "schema_version": "1.0.0", "event_id": event_id,
        "event_type": event_type, "plugin_slug": "fixture",
        "plugin_version": "1.0", "role": role,
        "observed_at": "2026-12-28T00:00:00Z",
        "provenance": {"source": "fixture"}, "data": data,
    }


def test_baseline_matching_excludes_core_surface_but_keeps_plugin_delta():
    baseline = [event("state.observed", "subscriber", {
        "url": "http://localhost:8089/", "path": "/",
        "skeleton_hash": "same-core"}, "baseline-state")]
    target = [
        event("state.observed", "subscriber", {
            "url": "http://localhost:8089/", "path": "/",
            "skeleton_hash": "same-core"}, "target-state"),
        event("surface.registered", "administrator", {
            "surface": "ajax_priv", "action": "plugin_save"}, "surface"),
        event("action.discovered", "subscriber", {
            "kind": "form_submit", "ajax_action": "plugin_save",
            "nonce_fields": ["security"], "state_url": "/settings/"},
            "action"),
        event("nonce.observed", "subscriber", {
            "name": "security", "value": "nonce-value",
            "page_url": "/settings/"}, "nonce"),
    ]
    annotated, summary = attribute_events_to_baseline(target, baseline)
    assert summary["available"] is True
    assert summary["event_counts"]["baseline"] == 1
    assert summary["event_counts"]["plugin_specific"] == 3
    labels = label_events(annotated, plugin_slug="fixture")
    assert len(labels) == 1
    assert labels[0]["ajax_action"] == "plugin_save"


def test_missing_baseline_marks_observations_unknown_and_suppresses_labels():
    target = [
        event("action.discovered", "subscriber", {
            "kind": "form_submit", "ajax_action": "plugin_save",
            "nonce_fields": ["security"], "state_url": "/settings/"},
            "action"),
        event("nonce.observed", "subscriber", {
            "name": "security", "value": "nonce-value",
            "page_url": "/settings/"}, "nonce"),
    ]
    annotated, summary = attribute_events_to_baseline(target, None)
    assert summary["available"] is False
    assert summary["event_counts"]["unresolved"] == 2
    assert label_events(annotated, plugin_slug="fixture") == []