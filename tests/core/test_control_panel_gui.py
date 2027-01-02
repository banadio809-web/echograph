"""Regression coverage for the Temodar-style EchoGraph audit workspace."""
import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


CP = Path(__file__).resolve().parents[2] / "control-panel"
APP_PY = CP / "backend" / "app.py"


@pytest.fixture()
def panel(tmp_path, monkeypatch):
    monkeypatch.setenv("TROVE_DIR", str(tmp_path / "trove"))
    monkeypatch.setenv("SCAN_MODE", "harness")
    monkeypatch.delenv("ECHOGRAPH_API_TOKEN", raising=False)
    name = "cp_gui_" + tmp_path.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, APP_PY)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_gui_is_default_and_classic_panel_remains_available(panel):
    client = TestClient(panel.app)

    for path in ("/", "/gui", "/gui.html"):
        response = client.get(path)
        assert response.status_code == 200
        assert "gui.js" in response.text
        assert "Audit Workspace" in response.text

    classic = client.get("/classic")
    assert classic.status_code == 200
    assert "app.js" in classic.text
    assert client.get("/gui.js").status_code == 200
    assert client.get("/gui.css").status_code == 200


def test_artifact_list_exposes_real_output_files(panel, tmp_path):
    output = tmp_path / "out"
    (output / "cog4").mkdir(parents=True)
    (output / "pipeline_summary.json").write_text('{"counts": {}}', encoding="utf-8")
    (output / "cog4" / "cog4_summary.json").write_text('{"open_count": 1}', encoding="utf-8")
    panel.trove_store({
        "id": "EG-GUI-ART",
        "source": "harness",
        "target": "fixture",
        "out_dir": str(output),
        "status": "completed",
    })
    client = TestClient(panel.app)

    response = client.get("/api/trove/EG-GUI-ART/artifact-list")
    assert response.status_code == 200
    assert {item["name"] for item in response.json()} == {
        "pipeline_summary.json",
        "cog4/cog4_summary.json",
    }

    download = client.get("/api/trove/EG-GUI-ART/artifacts/cog4/cog4_summary.json")
    assert download.status_code == 200
    assert download.json() == {"open_count": 1}


def test_scan_submission_accepts_gui_engine_payload(panel, monkeypatch, tmp_path):
    async def fake_run_demo(scan):
        return None

    monkeypatch.setattr(panel, "SCAN_MODE", "demo")
    monkeypatch.setattr(panel, "run_demo", fake_run_demo)
    client = TestClient(panel.app, raise_server_exceptions=False)

    response = client.post(
        "/api/scans",
        json={
            "target": str(CP / "tests-fixture" / "demo-plugin"),
            "target_type": "plugin-dir",
            "out_dir": str(tmp_path / "out"),
            "mode": "quick",
            "stop_after": "cog4",
            "triage_mode": "mock",
            "offline": True,
            "engines": [{"id": "echograph", "on": True, "focus": []}],
        },
    )

    assert response.status_code == 200, response.text
    assert response.json()["engines"] == [{"id": "echograph", "on": True, "focus": []}]


def test_missing_target_is_recorded_without_artifact_404(panel, tmp_path):
    client = TestClient(panel.app, raise_server_exceptions=False)
    response = client.post(
        "/api/scans",
        json={
            "target": str(tmp_path / "missing-target"),
            "target_type": "plugin-dir",
            "out_dir": str(tmp_path / "missing-out"),
            "mode": "quick",
            "stop_after": "cog4",
            "triage_mode": "real",
            "offline": True,
            "engines": [],
        },
    )

    assert response.status_code == 200, response.text
    scan = response.json()
    assert scan["status"] == "failed"
    assert "Target not found" in scan["error"]
    assert "Target not found" in scan["findings_list"][0]["title"]
    assert panel.trove_get_by_id(scan["id"])["error"] == scan["error"]

    artifacts = client.get(f"/api/trove/{scan['id']}/artifact-list")
    assert artifacts.status_code == 200
    assert artifacts.json() == []


def test_zip_folder_is_expanded_and_repo_alias_is_normalized(panel, monkeypatch, tmp_path):
    target = tmp_path / "top targets"
    target.mkdir()
    (target / "b.zip").write_bytes(b"b")
    (target / "a.zip").write_bytes(b"a")
    (target / "notes.txt").write_text("not a plugin", encoding="utf-8")
    (target / "nested").mkdir()
    (target / "nested" / "ignored.zip").write_bytes(b"nested")

    async def fake_run_harness(scan):
        return None

    monkeypatch.setattr(panel, "run_harness", fake_run_harness)
    client = TestClient(panel.app)
    response = client.post(
        "/api/scans",
        json={
            "target": str(target),
            "target_type": "repo",
            "out_dir": str(tmp_path / "out"),
            "mode": "quick",
            "stop_after": "cog4",
            "triage_mode": "real",
            "max_plugins": 50,
            "engines": [],
        },
    )

    assert response.status_code == 200, response.text
    scan = response.json()
    assert scan["target_type"] == "zip-folder"
    assert scan["max_plugins"] == 50
    assert [Path(value).name for value in scan["batch_targets"]] == ["a.zip", "b.zip"]


def test_zip_folder_limit_and_old_plugin_dir_mistake_fail_before_launch(panel, monkeypatch, tmp_path):
    target = tmp_path / "top targets"
    target.mkdir()
    (target / "one.zip").write_bytes(b"one")
    (target / "two.zip").write_bytes(b"two")

    async def fake_run_harness(scan):
        raise AssertionError("invalid targets must not launch the harness")

    monkeypatch.setattr(panel, "run_harness", fake_run_harness)
    client = TestClient(panel.app, raise_server_exceptions=False)
    base = {
        "target": str(target),
        "out_dir": str(tmp_path / "out"),
        "mode": "quick",
        "stop_after": "cog4",
        "triage_mode": "real",
        "engines": [],
    }

    limited = client.post("/api/scans", json={**base, "target_type": "zip-folder", "max_plugins": 1})
    assert limited.status_code == 200, limited.text
    assert limited.json()["status"] == "failed"
    assert "exceeding the batch limit" in limited.json()["error"]

    mistaken = client.post("/api/scans", json={**base, "target_type": "plugin-dir"})
    assert mistaken.status_code == 200, mistaken.text
    assert mistaken.json()["status"] == "failed"
    assert "folder of 2 plugin ZIP" in mistaken.json()["error"]
    assert "No scan was started" in mistaken.json()["error"]


def test_batch_aggregation_preserves_failures_and_receipt_state(panel, monkeypatch, tmp_path):
    target = tmp_path / "zips"
    target.mkdir()
    (target / "a.zip").write_bytes(b"a")
    (target / "b.zip").write_bytes(b"b")
    output = tmp_path / "batch-out"

    async def fake_child(scan, zip_path, index, total):
        if index == 1:
            return {
                "index": index, "target": str(zip_path), "slug": "a", "version": "1.0",
                "out_dir": str(output / "plugin-0001"), "status": "completed", "exit_code": 0,
                "error": None,
                "summary": {"counts": {"graph_nodes": 3, "open_paths_after_cog4": 2},
                            "degraded": False, "degraded_reasons": [], "mock_warning": None},
                "receipt_status": {"present": True, "verified": True, "chain_entries": 6},
                "open_count": 2,
                "open_paths": [{"class_id": "xss", "sink": "echo", "file": "a.php", "line": 4}],
                "degraded": False, "degraded_reasons": [],
            }
        return {
            "index": index, "target": str(zip_path), "slug": "b", "version": None,
            "out_dir": str(output / "plugin-0002"), "status": "failed", "exit_code": 1,
            "error": "HeaderNotFoundError: no header", "summary": None,
            "receipt_status": {"present": False, "verified": False, "status": "missing"},
            "open_count": 0, "open_paths": [], "degraded": False, "degraded_reasons": [],
        }

    monkeypatch.setattr(panel, "_run_batch_child", fake_child)
    scan = {
        "id": "EG-BATCH-TEST", "target": str(target), "target_type": "zip-folder",
        "source": "harness", "status": "running", "stage": 0, "out_dir": str(output),
        "stop_after": "cog4", "triage_mode": "real", "mode": "quick",
        "batch_targets": [str(target / "a.zip"), str(target / "b.zip")],
    }
    asyncio.run(panel.run_batch_harness(scan))

    assert scan["status"] == "completed_partial"
    assert scan["exit_code"] == 1
    assert scan["summary"]["counts"]["batch_completed"] == 1
    assert scan["summary"]["counts"]["batch_failed"] == 1
    assert scan["summary"]["counts"]["open_paths_after_cog4"] == 2
    assert scan["run_receipt_status"]["verified"] is False
    assert len(scan["findings_paths"]) == 1
    assert any("HeaderNotFoundError" in finding["title"] for finding in scan["findings_list"])
    batch_summary = json.loads((output / "batch_summary.json").read_text(encoding="utf-8"))
    assert batch_summary["plugin_count"] == 2
    assert batch_summary["failed"] == 1
    assert panel.trove_get_by_id(scan["id"])["exit_code"] == 1
