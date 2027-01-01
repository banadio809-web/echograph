
"""S10: control-panel truthfulness — demo/harness trove separation, degraded
round-trip, SQLite-indexed reads, gates.db per-path findings, honest UI."""
import importlib.util
import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

CP = Path(__file__).resolve().parents[2] / "control-panel"
APP_PY = CP / "backend" / "app.py"
APP_JS = (CP / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (CP / "index.html").read_text(encoding="utf-8")


@pytest.fixture()
def panel(tmp_path, monkeypatch):
    trove = tmp_path / "trove"
    monkeypatch.setenv("TROVE_DIR", str(trove))
    monkeypatch.setenv("SCAN_MODE", "harness")
    monkeypatch.delenv("ECHOGRAPH_API_TOKEN", raising=False)
    name = "cp_backend_s10_" + tmp_path.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, APP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _scan(sid, source, degraded=False):
    return {
        "id": sid, "source": source, "target": "demo-plugin", "target_type": "plugin-dir",
        "mode": "quick", "status": "completed", "out_dir": "out",
        "stop_after": "cog4", "triage_mode": "mock",
        "summary": {"degraded": degraded, "degraded_reasons": ["g3t: stub"] if degraded else [],
                    "degraded_label": "stubbed" if degraded else None,
                    "triage_mode": "mock",
                    "mock_warning": "MOCK IN EFFECT" if degraded else None,
                    "counts": {"open_paths_after_cog4": 1}},
        "run_receipt_summary": {"degraded": degraded, "degraded_reasons": ["g3t: stub"] if degraded else []},
        "findings_list": [], "findings": 0,
        "findings_paths": [{"class_id": "sqli", "sink": "$wpdb->query", "file": "a.php", "line": 7, "status": "OPEN"}],
    }


# --- demo vs harness separation ---
def test_s10_demo_never_in_default_trove(panel):
    panel.trove_store(_scan("EG-DEMO1", "demo"))
    panel.trove_store(_scan("EG-HARN1", "harness"))
    ids = [r["id"] for r in panel.trove_load()]
    assert ids == ["EG-HARN1"]
    demo_ids = [r["id"] for r in panel.trove_load("demo")]
    assert demo_ids == ["EG-DEMO1"]
    harness_jsonl = panel.TROVE_INDEX.read_text(encoding="utf-8")
    demo_jsonl = panel.TROVE_DEMO_INDEX.read_text(encoding="utf-8")
    assert "EG-DEMO1" not in harness_jsonl and "EG-HARN1" in harness_jsonl
    assert "EG-DEMO1" in demo_jsonl


def test_s10_trove_record_carries_source(panel):
    rec = panel.trove_store(_scan("EG-SRC1", "demo"))
    assert rec["source"] == "demo"
    got = panel.trove_get_by_id("EG-SRC1")
    assert got["source"] == "demo"


# --- degraded survives round-trip end to end ---
def test_s10_degraded_reasons_and_label_survive_trove(panel):
    panel.trove_store(_scan("EG-DEG1", "harness", degraded=True))
    rec = panel.trove_get_by_id("EG-DEG1")
    assert rec["summary"]["degraded"] is True
    assert rec["summary"]["degraded_reasons"] == ["g3t: stub"]
    assert rec["summary"]["degraded_label"] == "stubbed"
    assert rec["run_receipt_summary"]["degraded_reasons"] == ["g3t: stub"]


def test_s10_degraded_label_from_receipt_summary(panel):
    # run_harness copies degraded_label into run_receipt_summary; trove read
    # must not drop it even on legacy rows lacking it in summary.
    scan = _scan("EG-DEG2", "harness", degraded=True)
    scan["summary"].pop("degraded_label", None)
    scan["run_receipt_summary"]["degraded_label"] = "receipt-label"
    panel.trove_store(scan)
    rec = panel.trove_get_by_id("EG-DEG2")
    assert rec["run_receipt_summary"]["degraded_label"] == "receipt-label"


# --- indexed reads ---
def test_s10_trove_load_limit(panel):
    for i in range(5):
        panel.trove_store(_scan(f"EG-LIM{i}", "harness"))
    assert len(panel.trove_load(limit=2)) == 2
    assert len(panel.trove_load()) == 5


def test_s10_sqlite_index_exists(panel):
    panel.trove_store(_scan("EG-IDX1", "harness"))
    assert panel.TROVE_DB.is_file()
    conn = sqlite3.connect(str(panel.TROVE_DB))
    try:
        rows = conn.execute("SELECT id, source FROM scans").fetchall()
    finally:
        conn.close()
    assert rows == [("EG-IDX1", "harness")]


# --- per-path findings from gates.db ---
def test_s10_open_paths_from_gates_db(panel, tmp_path):
    db = tmp_path / "cog4" / "gates.db"
    db.parent.mkdir(parents=True)
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE candidate_paths (class_id TEXT, sink_node TEXT, canonical_file TEXT, line INTEGER, status TEXT)")
    conn.execute("INSERT INTO candidate_paths VALUES ('sqli', '$wpdb->query', 'a.php', 7, 'OPEN')")
    conn.execute("INSERT INTO candidate_paths VALUES ('xss', 'echo', 'b.php', 3, 'KILLED')")
    conn.commit(); conn.close()
    paths = panel._open_paths_from_gates_db(db)
    assert paths == [{"class_id": "sqli", "sink": "$wpdb->query", "file": "a.php", "line": 7, "status": "OPEN"}]
    assert panel._open_paths_from_gates_db(tmp_path / "missing.db") == []


# --- HTTP shapes unchanged on SQLite ---
def test_s10_trove_endpoints(panel):
    from fastapi.testclient import TestClient
    panel.trove_store(_scan("EG-DEMO1", "demo"))
    panel.trove_store(_scan("EG-HARN1", "harness", degraded=True))
    panel.trove_store(_scan("EG-HARN2", "harness"))
    client = TestClient(panel.app, raise_server_exceptions=False)
    r = client.get("/api/trove")
    assert r.status_code == 200
    assert {x["id"] for x in r.json()} == {"EG-HARN1", "EG-HARN2"}
    r = client.get("/api/trove?source=demo")
    assert {x["id"] for x in r.json()} == {"EG-DEMO1"}
    r = client.get("/api/trove/EG-HARN1")
    assert r.status_code == 200 and r.json()["summary"]["degraded"] is True
    r = client.get("/api/trove/EG-HARN1/diff/EG-HARN2")
    assert r.status_code == 200
    body = r.json()
    assert "new_paths" in body and "fixed_paths" in body and "shared_paths" in body
    assert "counts_delta" in body


def test_s10_health_reports_mode_loudly(panel):
    from fastapi.testclient import TestClient
    client = TestClient(panel.app, raise_server_exceptions=False)
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "harness" and body["source"] == "harness"
    assert "repo" not in json.dumps(body).lower() or "wp_audit" not in json.dumps(body).lower()


# --- UI honesty (grep-level) ---
def test_s10_ui_no_fake_login():
    assert "demo-password" not in APP_JS and "demo-password" not in INDEX_HTML
    assert "operator@echograph.local" not in INDEX_HTML
    assert 'id="loginToken"' in INDEX_HTML
    assert "sessionStorage" in APP_JS and "eg_token" in APP_JS
    assert "x-token" in APP_JS
    assert "Local mode" in APP_JS  # loopback-open state named, no form theatrics


def test_s10_ui_focus_chips_map_to_modes():
    assert "data-chip=" not in APP_JS and "data-chip" not in APP_JS.replace("data-focus-mode", "")
    assert "focus-mode" in APP_JS or "FOCUS_SHORTCUTS" in APP_JS
    assert "engineState[e.id].focus" not in APP_JS
    # shortcuts set the real scan-mode select
    assert "$('#fMode').value=c.dataset.focusMode" in APP_JS


def test_s10_ui_degraded_banner_and_demo_labels():
    assert "degradedBanner" in INDEX_HTML
    assert "DEGRADED RUN" in APP_JS
    assert "[DEMO]" in APP_JS
    assert "source:'demo'" in APP_JS  # browser seeds labelled demo
    assert "troveShowDemo" in INDEX_HTML  # demo hidden from trove by default


def test_s10_engine_flags_match_cli(panel):
    main_py = Path(__file__).resolve().parents[2] / "wp_audit_harness" / "__main__.py"
    src = main_py.read_text(encoding="utf-8")
    for flag in panel.ENGINE_FLAGS.values():
        assert flag in src, flag
    # semgrep has no CLI flag of its own; it rides the opengrep bridge.
    assert panel.ENGINE_FLAGS["semgrep"] == "--run-opengrep"
