"""Unit tests for cog7_seven.batch (resumable Playwright batch).

The pipeline is monkeypatched; these tests cover grouping, bookmark
persistence/resume, skip paths, and failure isolation without a lab.
"""
from __future__ import annotations

import json
from pathlib import Path

import cog7_seven.batch as batch


def _findings(tmp_path: Path, rows):
    p = tmp_path / "findings.ndjson"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return p


def _row(slug, version="1.0"):
    return {
        "plugin_slug": slug,
        "plugin_version": version,
        "entrypoint": {"kind": "ajax", "id": "wp_ajax_x"},
        "rule_id": "r1",
    }


class _Result:
    def __init__(self, summary):
        self.summary = summary


def test_batch_skips_missing_zip_and_marks_processed(tmp_path):
    # Divergence closure: zip-missing plugins are NOT marked processed;
    # they stay pending and are retried once the zip arrives (see
    # tests/test_divergence_closure.py::test_cog7_zip_missing_not_processed_and_retried).
    findings = _findings(tmp_path, [_row("alpha"), _row("beta")])
    out = tmp_path / "out"
    bookmark = batch.run_batch(
        findings, tmp_path / "plugins", out, None,
        Path("daemon.exe"), Path("worker.js"),
    )
    assert bookmark["plugins_total"] == 2
    assert bookmark["plugins_processed"] == 0
    assert bookmark["skipped_no_zip"] == 2
    saved = json.loads((out / "bookmark.json").read_text(encoding="utf-8"))
    assert saved["processed_plugin_keys"] == []


def test_batch_resume_skips_processed(tmp_path, monkeypatch):
    findings = _findings(tmp_path, [_row("alpha")])
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "alpha.1.0.zip").write_bytes(b"PK")
    out = tmp_path / "out"
    calls = []

    def fake_pipeline(cfg):
        calls.append(cfg.plugin_slug)
        return _Result({"status": "ok", "labels": 0,
                        "static_join_matches": 0, "obligations": 0})

    monkeypatch.setattr(batch, "run_echospider_pipeline", fake_pipeline)
    monkeypatch.setattr("subprocess.run", lambda *a, **k: None)

    first = batch.run_batch(findings, plugins, out, None,
                            Path("daemon.exe"), Path("worker.js"))
    assert first["plugins_processed"] == 1
    assert calls == ["alpha"]

    second = batch.run_batch(findings, plugins, out, None,
                             Path("daemon.exe"), Path("worker.js"))
    assert second["plugins_processed"] == 1
    assert calls == ["alpha"]  # not re-run on resume


def test_batch_counts_labels_and_joiners(tmp_path, monkeypatch):
    findings = _findings(tmp_path, [_row("alpha")])
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "alpha.1.0.zip").write_bytes(b"PK")
    out = tmp_path / "out"

    def fake_pipeline(cfg):
        cfg.out_dir.mkdir(parents=True, exist_ok=True)
        (cfg.out_dir / "labels.jsonl").write_text(
            json.dumps({"label": "x"}) + "\n", encoding="utf-8")
        (cfg.out_dir / "joined_candidates.jsonl").write_text(
            json.dumps({"static_candidate_id": "c1"}) + "\n"
            + json.dumps({"static_candidate_id": ""}) + "\n",
            encoding="utf-8")
        return _Result({"status": "ok", "labels": 1,
                        "static_join_matches": 1, "obligations": 1})

    monkeypatch.setattr(batch, "run_echospider_pipeline", fake_pipeline)
    monkeypatch.setattr("subprocess.run", lambda *a, **k: None)

    bookmark = batch.run_batch(findings, plugins, out, None,
                               Path("daemon.exe"), Path("worker.js"))
    assert bookmark["labels_found"] == 1
    assert bookmark["obligations"] == 1
    assert bookmark["joiners_found"] == 1
    joiners = (out / "joiners.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(joiners) == 1
    assert json.loads(joiners[0])["static_candidate_id"] == "c1"


def test_batch_pipeline_exception_is_recorded_not_fatal(tmp_path, monkeypatch):
    findings = _findings(tmp_path, [_row("alpha"), _row("beta")])
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "alpha.1.0.zip").write_bytes(b"PK")
    (plugins / "beta.1.0.zip").write_bytes(b"PK")
    out = tmp_path / "out"

    def flaky(cfg):
        if cfg.plugin_slug == "alpha":
            raise RuntimeError("boom")
        return _Result({"status": "ok", "labels": 0,
                        "static_join_matches": 0, "obligations": 0})

    monkeypatch.setattr(batch, "run_echospider_pipeline", flaky)
    monkeypatch.setattr("subprocess.run", lambda *a, **k: None)

    bookmark = batch.run_batch(findings, plugins, out, None,
                               Path("daemon.exe"), Path("worker.js"))
    # H2: a plugin whose pipeline raised is NOT processed (retries on
    # resume); only the successful beta counts.
    assert bookmark["plugins_processed"] == 1
    assert "alpha@1.0" not in (bookmark.get("processed_plugin_keys") or [])
    assert bookmark["errors"] >= 1
    assert bookmark["last_result"] == "ok"  # beta ran after alpha failed
