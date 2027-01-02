import json
from pathlib import Path

import cog7_seven.batch as batch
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


def test_pipeline_labels_unresolved_at_capped_confidence_without_baseline(
        monkeypatch, tmp_path):
    # P0-2 fix: no-baseline runs keep labels but capped + stamped unresolved.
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
    assert result.summary["labels"] >= 1
    labels = [
        json.loads(line)
        for line in Path(result.artifacts["labels"])
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    assert labels and all(label.get("baseline_attribution") == "unresolved" for label in labels)
    assert all(float(label.get("confidence") or 1) <= 0.5 for label in labels)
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
    # P0-2 fix: unresolved labels are kept (capped confidence), not discarded.
    assert result.summary["labels"] >= 1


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

# --------------------------------------------------------------------------
# Batch retry policy: blocked_setup must NOT be marked processed, so a
# rerun retries the plugin once providers are configured. (Flaws 1/2.)
# --------------------------------------------------------------------------

def _batch_fixtures(tmp_path):
    findings = tmp_path / "findings.jsonl"
    findings.write_text(json.dumps({
        "plugin_slug": "blocked-one", "plugin_version": "1.0.0",
    }) + "\n", encoding="utf-8")
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    (plugins_dir / "blocked-one.1.0.0.zip").write_bytes(b"pk")
    out_dir = tmp_path / "out"
    kwargs = dict(
        findings_path=findings, plugins_dir=plugins_dir, out_dir=out_dir,
        accounts_path=None, daemon_path=Path("daemon"),
        worker_path=Path("worker.js"),
    )
    return out_dir, kwargs


class _BlockedResult:
    summary = {"status": "blocked_setup", "labels": 0,
               "static_join_matches": 0, "obligations": 0}


class _OkResult:
    summary = {"status": "incomplete_baseline", "labels": 0,
               "static_join_matches": 0, "obligations": 0}


def test_blocked_setup_plugin_not_marked_processed_and_retried(
        monkeypatch, tmp_path):
    out_dir, kwargs = _batch_fixtures(tmp_path)
    calls = {"n": 0}

    def fake_pipeline(cfg):
        calls["n"] += 1
        # batch must pass baseline_url=None cleanly when unset
        assert cfg.baseline_url is None
        assert callable(cfg.state_snapshot) is False
        return _BlockedResult()

    monkeypatch.setattr(batch, "run_echospider_pipeline", fake_pipeline)
    first = batch.run_batch(**kwargs)
    assert calls["n"] == 1
    assert first["last_result"] == "blocked_setup"
    assert first["blocked_setup"] == 1
    assert first["processed_plugin_keys"] == []
    on_disk = json.loads((out_dir / "bookmark.json").read_text(encoding="utf-8"))
    assert on_disk["processed_plugin_keys"] == []
    assert on_disk["blocked_setup"] == 1

    # Rerun retries the same plugin (not skipped as processed).
    monkeypatch.setattr(batch, "run_echospider_pipeline",
                        lambda cfg: (calls.__setitem__("n", calls["n"] + 1), _OkResult())[1])
    second = batch.run_batch(**kwargs)
    assert calls["n"] == 2
    assert second["processed_plugin_keys"] == ["blocked-one@1.0.0"]


def test_batch_passes_providers_and_baseline_when_configured(monkeypatch, tmp_path):
    out_dir, kwargs = _batch_fixtures(tmp_path)
    seen = {}

    def fake_pipeline(cfg):
        seen["baseline_url"] = cfg.baseline_url
        seen["snapshot"] = cfg.state_snapshot
        seen["restore"] = cfg.state_restore
        return _OkResult()

    monkeypatch.setattr(batch, "run_echospider_pipeline", fake_pipeline)
    snap = lambda: {"snapshot_id": "s1", "state_hash": "h1"}  # noqa: E731
    restore = lambda s: {"restored": True, **s}  # noqa: E731
    result = batch.run_batch(
        **kwargs, baseline_url="http://localhost:8090",
        state_snapshot=snap, state_restore=restore)
    assert seen == {"baseline_url": "http://localhost:8090",
                    "snapshot": snap, "restore": restore}
    assert result["processed_plugin_keys"] == ["blocked-one@1.0.0"]


def test_plugin_zip_cli_without_providers_errors_loudly_without_state(
        monkeypatch, tmp_path):
    out_dir = tmp_path / "cli-out"
    zip_path = tmp_path / "p.zip"
    zip_path.write_bytes(b"pk")
    called = []
    monkeypatch.setattr(pipeline, "run_echospider_pipeline",
                        lambda cfg: called.append(cfg))
    rc = pipeline.main([
        "--plugin", "blocked-one", "--out", str(out_dir),
        "--plugin-zip", str(zip_path),
    ])
    assert rc == 2
    assert called == []
    assert not (out_dir / "summary.json").exists()

# --- Cog4 OPEN join source (audit P0-2) -----------------------------------

def _cog4_row(orig_id="cand-1", hook="wp_ajax_nopriv_plugin_save", sink="update_option",
              file="includes/admin.php", line=42, cls="arbitrary_options_update",
              metadata=None, status="OPEN"):
    return {
        "id": orig_id, "class_id": cls, "canonical_file": file, "line": line,
        "source_node": "plugin_save_handler", "sink_node": sink,
        "hook": hook, "metadata_json": json.dumps(metadata or {}),
        "status": status,
    }


def _label(action="plugin_save", role="anonymous", hook_kind="ajax_nopriv",
           label="anon_reachable_ajax_nopriv", confidence=0.95):
    return {
        "plugin_slug": "fixture-plugin", "plugin_version": "1.0.0",
        "label": label, "role": role, "handler": "plugin_save_handler",
        "ajax_action": action, "confidence": confidence,
        "entrypoint": {"kind": hook_kind, "id": action},
    }


def _join_one(rows, label):
    cands = pipeline.cog4_rows_to_candidates(
        rows, plugin_slug="fixture-plugin", plugin_version="1.0.0")
    merged = pipeline.merge_join_candidates(cands)
    return pipeline.join_labels_with_static([label], merged)


def test_cog4_open_exact_unauthenticated_becomes_corroborated_and_sealed():
    from cog7_seven.closure import verify_lab_receipt

    joined, obligations = _join_one([_cog4_row()], _label())
    assert len(joined) == 1
    rec = joined[0]
    assert rec["static_candidate_id"] == "cog4:cand-1"
    assert rec["signal_level"] == "corroborated", rec
    assert rec["annotations"]["matched_origins"] == ["cog4_open"]
    results, bindings = pipeline.lab_results_for_joins(joined, obligations)
    assert len(results) == 1
    assert bindings[0]["obligation_id"] == rec["obligation_id"]
    ok, err = verify_lab_receipt(results[0], rec["obligation_id"])
    assert ok, err
    assert results[0]["annotations"]["join_label"]["label"] == "anon_reachable_ajax_nopriv"


def test_cog4_substring_only_match_stays_weak_and_emits_no_lab_record():
    joined, obligations = _join_one(
        [_cog4_row(orig_id="cand-sub", hook="wp_ajax_nopriv_save_all_settings")],
        _label(action="save"))
    assert joined and joined[0]["match_quality"] == 0.3
    assert joined[0]["signal_level"] == "weak_match"
    results, _ = pipeline.lab_results_for_joins(joined, obligations)
    assert results == []


def test_cog4_guarded_candidate_emits_no_closure_ready_record():
    guarded = _cog4_row(metadata={"guard_proof": {"dominates_sink": True, "type": "capability"}})
    joined, obligations = _join_one([guarded], _label())
    assert joined and joined[0]["guard_verdict"] == "guarded"
    results, _ = pipeline.lab_results_for_joins(joined, obligations)
    assert results == []


def test_cog4_dedupe_with_go_finding_by_canonical_fingerprint():
    go = {
        "candidate_id": "go-1", "origin": "echograph_adapter",
        "plugin_slug": "fixture-plugin", "plugin_version": "1.0.0",
        "vuln_class_hint": "arbitrary_options_update",
        "entrypoint": {"kind": "ajax_nopriv", "id": "plugin_save"},
        "source": {"path": "includes/admin.php"},
        "sink": {"target": "update_option", "site": "includes/admin.php", "line": 42},
        "guards_observed": [], "evidence_refs": ["go:1"],
    }
    cog4 = pipeline.cog4_rows_to_candidates(
        [_cog4_row()], plugin_slug="fixture-plugin", plugin_version="1.0.0")
    merged = pipeline.merge_join_candidates([go], cog4)
    assert len(merged) == 1
    ann = merged[0]["annotations"]
    assert set(ann["merged_candidate_ids"]) == {"go-1", "cog4:cand-1"}
    assert {"echograph_adapter", "cog4_open"} <= set(ann["origins"])


def test_load_cog4_open_candidates_from_sqlite(tmp_path):
    import sqlite3 as _sq
    db = tmp_path / "gates.db"
    conn = _sq.connect(str(db))
    conn.execute(
        "CREATE TABLE candidate_paths (id TEXT, class_id TEXT, canonical_file TEXT, "
        "line INTEGER, source_node TEXT, sink_node TEXT, hook TEXT, metadata_json TEXT, "
        "status TEXT)"
    )
    conn.execute(
        "INSERT INTO candidate_paths VALUES ('c1','arbitrary_options_update',"
        "'includes/admin.php',42,'src','update_option','wp_ajax_nopriv_plugin_save',"
        "'{}','OPEN')"
    )
    conn.execute(
        "INSERT INTO candidate_paths VALUES ('c2','xss','a.php',7,'src','echo',"
        "'wp_ajax_nopriv_x','{}','KILLED')"
    )
    conn.commit()
    conn.close()
    rows, unknown = pipeline.load_cog4_open_candidates(db)
    assert unknown == []
    assert [r["id"] for r in rows] == ["c1"]
