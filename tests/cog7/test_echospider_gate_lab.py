"""Pytest wrapper for the EchoSpider PHP introspection gate lab.

Runs tests/lab/echospider_gate_lab.py against a disposable WordPress
instance (pinned download + SQLite drop-in + PHP built-in server).
Skips cleanly when PHP is unavailable or the WordPress download is not
reachable, so the normal unit suite never depends on network or docker.
Set ECHOSPIDER_LAB_RUN=1 to force a run (fail instead of skip).
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LAB_SCRIPT = ROOT / "tests" / "lab" / "echospider_gate_lab.py"


def _php_available() -> bool:
    return shutil.which("php") is not None


def _network_available() -> bool:
    url = os.environ.get("ECHOSPIDER_LAB_WP_URL", "https://wordpress.org/")
    try:
        req = urllib.request.Request(
            url, method="HEAD", headers={"User-Agent": "echospider-gate-lab"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status < 500
    except Exception:
        return False


def _load_lab():
    spec = importlib.util.spec_from_file_location("echospider_gate_lab", LAB_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(
    os.environ.get("ECHOSPIDER_LAB_RUN") != "1"
    and (not _php_available() or not _network_available()),
    reason="requires php and network access to download disposable WordPress",
)
def test_echospider_gate_lab_all_scenarios():
    if not _php_available():
        pytest.fail("ECHOSPIDER_LAB_RUN=1 but php is not on PATH")
    lab = _load_lab()
    results = lab.run_gate_lab(verbose=False)
    assert len(results) == 9
    assert all(r["ok"] for r in results.values()), results