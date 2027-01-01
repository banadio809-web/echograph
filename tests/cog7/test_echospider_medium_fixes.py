"""Regression tests for the medium-finding fixes: labeler tiers, exact
join matching, closure wiring, PHP agent gate, and contract parity hooks.
"""
from __future__ import annotations

import json
from pathlib import Path

from cog7_seven.echospider import label_events
from cog7_seven.echospider_pipeline import candidate_matches_label

ROOT = Path(__file__).resolve().parents[2]


def _ev(event_type, role, data, event_id):
    return {
        "schema_version": "1.0.0",
        "event_id": event_id,
        "event_type": event_type,
        "plugin_slug": "fixture",
        "plugin_version": "1.0",
        "role": role,
        "observed_at": "2026-12-29T00:00:00Z",
        "provenance": {"source": "browser_worker"},
        "data": data,
    }


def _base_events(nonce_name="security", nonce_page="/settings/", nonce_role="subscriber"):
    return [
        _ev("surface.registered", "administrator",
            {"surface": "ajax_priv", "action": "plugin_save"}, "s1"),
        _ev("action.discovered", "subscriber",
            {"kind": "form_submit", "ajax_action": "plugin_save",
             "nonce_fields": ["security"], "state_url": "/settings/"}, "a1"),
        _ev("nonce.observed", nonce_role,
            {"name": nonce_name, "value": "nonceval", "page_url": nonce_page}, "n1"),
    ]


def test_labeler_same_page_same_field_is_strong():
    labels = label_events(_base_events(), plugin_slug="fixture")
    assert len(labels) == 1
    assert labels[0]["match_strength"] == "field_and_page"
    assert labels[0]["confidence"] == 0.85


def test_labeler_same_page_other_field_is_weaker_tier():
    labels = label_events(_base_events(nonce_name="other_nonce"), plugin_slug="fixture")
    assert len(labels) == 1
    assert labels[0]["match_strength"] == "page_only"
    assert labels[0]["confidence"] == 0.5


def test_labeler_no_longer_falls_back_to_other_pages():
    labels = label_events(_base_events(nonce_page="/elsewhere/"), plugin_slug="fixture")
    assert labels == []


def test_labeler_other_role_nonce_does_not_label():
    labels = label_events(_base_events(nonce_role="editor"), plugin_slug="fixture")
    assert labels == []


def test_join_exact_match_only():
    label = {"ajax_action": "save", "handler": "wp_ajax_save"}
    near = {"entrypoint": {"id": "wp_ajax_save_settings", "callback": ""}}
    assert candidate_matches_label(near, label) is False
    exact_hook = {"entrypoint": {"id": "wp_ajax_save", "callback": ""}}
    assert candidate_matches_label(exact_hook, label) is True
    bare = {"entrypoint": {"id": "save", "callback": ""}}
    assert candidate_matches_label(bare, label) is True
    callback_exact = {"entrypoint": {"id": "other", "callback": "wp_ajax_save"}}
    assert candidate_matches_label(callback_exact, label) is True
    substring_cb = {"entrypoint": {"id": "x", "callback": "my_save_helper"}}
    assert candidate_matches_label(substring_cb, label) is False


def test_closure_lab_node_source_not_shadowed():
    from cog7_seven.closure import _lab_node
    node = _lab_node({
        "lab_id": "l1", "receipt": "r1", "verdict": "confirmed",
        "source": {"path": "/x"}, "entrypoint": {"kind": "ajax"},
        "sink": {"target": "t"}, "plugin_slug": "p", "plugin_version": "1",
    })
    props = node.to_record()["properties"]
    assert props["source"] == "isolated_lab"
    assert json.loads(props["subject_source"]) == {"path": "/x"}


def test_pipeline_closure_wiring_promotes_only_with_receipt(tmp_path, monkeypatch):
    import cog7_seven.echospider_pipeline as pipeline

    def fake_run(command, timeout=300):
        out = Path(command[command.index("--out") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        if "echospider-baseline" in command:
            out.write_text("", encoding="utf-8")
        elif "activate" in command:
            out.write_text("", encoding="utf-8")
        else:
            records = [
                _ev("surface.registered", "administrator",
                    {"surface": "ajax_priv", "action": "plugin_save"}, "s1"),
                _ev("action.discovered", "subscriber",
                    {"ajax_action": "plugin_save", "nonce_fields": ["security"],
                     "state_url": "/settings/"}, "a1"),
                _ev("nonce.observed", "subscriber",
                    {"name": "security", "value": "v", "page_url": "/settings/"}, "n1"),
            ]
            out.write_text("".join(json.dumps(r) + "\n" for r in records),
                           encoding="utf-8")
        return 0, "ok", ""

    monkeypatch.setattr(pipeline, "_run", fake_run)

    # Lab result whose subject matches the obligation built from the label.
    # Build the expected subject the same way _obligation_for_label does.
    from cog7_seven.echospider_pipeline import _obligation_for_label, _specs_for_labels
    label = {
        "label": "subscriber_visible_nonce_on_admin_action",
        "role": "subscriber", "ajax_action": "plugin_save",
        "handler": "wp_ajax_plugin_save", "state_url": "/settings/",
        "plugin_slug": "fixture", "plugin_version": "1.0",
    }
    spec = _specs_for_labels([label], [])[0]
    entry = {"kind": "ajax", "id": "plugin_save"}
    lab = [{
        "lab_id": "lab-1",
        "receipt": "receipt-1",
        "verdict": "confirmed",
        "plugin_slug": "fixture",
        "plugin_version": "1.0",
        "entrypoint": entry,
        "source": {"path": "/settings/"},
        "sink": {"target": "wp_ajax_plugin_save"},
        "effect": {"name": "saved"},
    }]
    from cog7_seven.closure import _spec_fingerprint
    from cog7_seven.lab_receipts import sign_result_receipt
    lab = [sign_result_receipt(
        lab[0], obligation_fingerprint=_spec_fingerprint(spec),
        key_id="lab1", key_material="test-secret")]
    lab_path = tmp_path / "lab.json"
    lab_path.write_text(json.dumps(lab), encoding="utf-8")

    cfg = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        baseline_url="http://localhost:8092",
        plugin_slug="fixture", plugin_version="1.0",
        out_dir=tmp_path / "out",
        daemon_path=Path("daemon"), worker_path=Path("worker.js"),
        roles=("subscriber",), discover_roles=False,
        lab_results_path=lab_path,
        lab_trusted_keys={"lab1": "test-secret"},
    )
    result = pipeline.run_echospider_pipeline(cfg)
    assert result.summary["closure_verified"] == 1
    closure = json.loads((tmp_path / "out" / "closure.json").read_text(encoding="utf-8"))
    assert closure["summary"]["verified"] == 1


def test_pipeline_without_lab_results_stays_candidate(tmp_path, monkeypatch):
    import cog7_seven.echospider_pipeline as pipeline

    def fake_run(command, timeout=300):
        out = Path(command[command.index("--out") + 1])
        out.parent.mkdir(parents=True, exist_ok=True)
        if "echospider-baseline" in command:
            out.write_text("", encoding="utf-8")
            return 0, "ok", ""
        records = [
            _ev("surface.registered", "administrator",
                {"surface": "ajax_priv", "action": "plugin_save"}, "s1"),
            _ev("action.discovered", "subscriber",
                {"ajax_action": "plugin_save", "nonce_fields": ["security"],
                 "state_url": "/settings/"}, "a1"),
            _ev("nonce.observed", "subscriber",
                {"name": "security", "value": "v", "page_url": "/settings/"}, "n1"),
        ]
        out.write_text("".join(json.dumps(r) + "\n" for r in records),
                       encoding="utf-8")
        return 0, "ok", ""

    monkeypatch.setattr(pipeline, "_run", fake_run)
    cfg = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        baseline_url="http://localhost:8092",
        plugin_slug="fixture", plugin_version="1.0",
        out_dir=tmp_path / "out2",
        daemon_path=Path("daemon"), worker_path=Path("worker.js"),
        roles=("subscriber",), discover_roles=False,
    )
    result = pipeline.run_echospider_pipeline(cfg)
    assert result.summary["labels"] == 1
    assert result.summary["closure_verified"] == 0
    assert not (tmp_path / "out2" / "closure.json").exists()


def test_php_introspection_agent_is_gated():
    php = (ROOT / "tools/echospider/php/echospider-introspection.php").read_text(encoding="utf-8")
    assert "__return_true" not in php
    assert "WP_ECHOSPIDER_LAB" in php
    assert "ECHOSPIDER_LAB_TOKEN" in php
    assert "hash_equals" in php
    assert "manage_options" in php
    assert "permission_callback" in php


def test_daemon_references_lab_token():
    go = (ROOT / "tools/echospider/daemon/main.go").read_text(encoding="utf-8")
    assert "X-Echospider-Lab-Token" in go
    assert "ECHOSPIDER_LAB_TOKEN" in go
    # Identity must be minted before stamping: no post-hoc slug mutation.
    assert ".PluginSlug =" not in go
    assert "finalizeEventIDs" in go
    assert "mintUniqueEventID" not in go  # no process-local counter
