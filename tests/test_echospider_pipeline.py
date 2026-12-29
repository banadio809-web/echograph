import json
import tempfile
from pathlib import Path

import cog7_seven.echospider_pipeline as pipeline
from cog7_seven.echospider import load_events


def event(event_type, role, data, event_id):
    return {
        "schema_version": "1.0.0", "event_id": event_id,
        "event_type": event_type, "plugin_slug": "fixture-plugin",
        "plugin_version": "1.0.0", "role": role,
        "observed_at": "2026-12-28T00:00:00Z",
        "provenance": {"source": "fixture"}, "data": data,
    }


def baseline_events():
    return [event("state.observed", "subscriber", {
        "url": "http://localhost:8090/", "path": "/",
        "skeleton_hash": "core-skeleton"}, "baseline-state")]


def target_events():
    return [
        event("state.observed", "subscriber", {
            "url": "http://localhost:8091/", "path": "/",
            "skeleton_hash": "core-skeleton"}, "target-state"),
        event("surface.registered", "administrator", {
            "surface": "ajax_priv", "action": "plugin_save"},
            "plugin-surface"),
        event("action.discovered", "subscriber", {
            "kind": "form_submit", "method": "post",
            "ajax_action": "plugin_save", "nonce_fields": ["security"],
            "state_url": "/settings/"}, "plugin-action"),
        event("nonce.observed", "subscriber", {
            "name": "security", "value": "nonce-canary",
            "source_kind": "hidden_input", "page_url": "/settings/"},
            "plugin-nonce"),
    ]


def mock_explore(monkeypatch, configured_baseline=True):
    calls = []

    def run(command, timeout=300):
        calls.append(command)
        plugin = command[command.index("--plugin") + 1]
        output = Path(command[command.index("--out") + 1])
        output.parent.mkdir(parents=True, exist_ok=True)
        records = baseline_events() if plugin == "echospider-baseline" \
            else target_events()
        output.write_text("".join(json.dumps(item) + "\n" for item in records),
                          encoding="utf-8")
        return 0, "completed", ""

    monkeypatch.setattr(pipeline, "_run", run)
    return calls


def test_pipeline_runs_baseline_first_and_labels_only_plugin_delta(
        monkeypatch, tmp_path):
    calls = mock_explore(monkeypatch)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        baseline_url="http://localhost:8090",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), roles=("subscriber",),
        discover_roles=False)
    result = pipeline.run_echospider_pipeline(config)
    assert calls[0][calls[0].index("--base-url") + 1] == config.baseline_url
    assert calls[1][calls[1].index("--base-url") + 1] == config.base_url
    assert result.summary["baseline_attribution"]["available"] is True
    assert result.summary["baseline_attribution"]["event_counts"]["baseline"] == 1
    assert result.summary["labels"] == 1
    attributed = load_events(result.artifacts["events"])
    state = next(item for item in attributed
                 if item["event_type"] == "state.observed")
    assert state["provenance"]["baseline_attribution"] == "baseline"


def test_pipeline_does_not_label_when_baseline_is_unavailable(
        monkeypatch, tmp_path):
    calls = mock_explore(monkeypatch, configured_baseline=False)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), roles=("subscriber",),
        discover_roles=False)
    result = pipeline.run_echospider_pipeline(config)
    assert len(calls) == 1
    assert result.summary["status"] == "incomplete_baseline"
    assert result.summary["labels"] == 0
    assert result.summary["baseline_attribution"]["available"] is False


def test_activation_is_blocked_without_snapshot_restore_provider(
        monkeypatch, tmp_path):
    calls = mock_explore(monkeypatch, configured_baseline=False)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), plugin_zip=Path("plugin.zip"))
    result = pipeline.run_echospider_pipeline(config)
    assert result.summary["status"] == "blocked_setup"
    assert calls == []


def test_plugin_state_is_restored_before_labeling(monkeypatch, tmp_path):
    calls = []
    snapshot = {"snapshot_id": "baseline-1", "state_hash": "state-1"}

    def run(command, timeout=300):
        calls.append(command)
        if "activate" in command:
            output = Path(command[command.index("--out") + 1])
            output.write_text("", encoding="utf-8")
        else:
            output = Path(command[command.index("--out") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text("".join(json.dumps(item) + "\n"
                                     for item in target_events()),
                              encoding="utf-8")
        return 0, "completed", ""

    monkeypatch.setattr(pipeline, "_run", run)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), plugin_zip=Path("plugin.zip"),
        roles=("subscriber",), discover_roles=False,
        state_snapshot=lambda: dict(snapshot),
        state_restore=lambda value: {
            "restored": True, "snapshot_id": value["snapshot_id"],
            "state_hash": value["state_hash"]})
    result = pipeline.run_echospider_pipeline(config)
    assert len(calls) == 2
    assert result.summary["isolation"]["verified"] is True
    assert result.summary["status"] == "incomplete_baseline"
    assert result.summary["labels"] == 0


def test_failed_plugin_restore_suppresses_exposure_labels(monkeypatch, tmp_path):
    calls = []

    def run(command, timeout=300):
        calls.append(command)
        if "activate" in command:
            output = Path(command[command.index("--out") + 1])
            output.write_text("", encoding="utf-8")
        else:
            output = Path(command[command.index("--out") + 1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text("".join(json.dumps(item) + "\n"
                                     for item in target_events()),
                              encoding="utf-8")
        return 0, "completed", ""

    monkeypatch.setattr(pipeline, "_run", run)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), plugin_zip=Path("plugin.zip"),
        roles=("subscriber",), discover_roles=False,
        state_snapshot=lambda: {"snapshot_id": "baseline-1",
                                "state_hash": "original"},
        state_restore=lambda value: {
            "restored": True, "snapshot_id": value["snapshot_id"],
            "state_hash": "different"})
    result = pipeline.run_echospider_pipeline(config)
    assert result.summary["status"] == "isolation_failed"
    assert result.summary["labels"] == 0


def test_interactive_mode_is_disabled_without_per_attempt_reset(
        monkeypatch, tmp_path):
    calls = mock_explore(monkeypatch, configured_baseline=False)
    config = pipeline.EchoSpiderConfig(
        base_url="http://localhost:8091",
        plugin_slug="fixture-plugin", plugin_version="1.0.0",
        out_dir=tmp_path / "out", daemon_path=Path("daemon"),
        worker_path=Path("worker.js"), interact=True,
        state_snapshot=lambda: {"snapshot_id": "baseline",
                                "state_hash": "hash"},
        state_restore=lambda value: {"restored": True, **value})
    result = pipeline.run_echospider_pipeline(config)
    assert result.summary["status"] == "blocked_setup"
    assert calls == []


def test_lab_failure_taxonomy_distinguishes_setup_gates():
    assert pipeline.classify_lab_failure(
        "activate", "plugin dependency missing")["failure_code"] == \
        "missing_dependency"
    assert pipeline.classify_lab_failure(
        "activate", "license required for premium feature")["failure_code"] == \
        "license_gate"
    fatal = pipeline.classify_lab_failure("activate", "PHP fatal error")
    assert fatal["failure_code"] == "activation_fatal"
    assert fatal["quarantine_recommended"] is True