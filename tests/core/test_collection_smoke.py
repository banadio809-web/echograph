"""Smoke: collection must complete without MemoryError or import crashes.

This guards the Phase 4 exit criterion: full-suite collection must not die
on policy-loading MemoryError. Runs collect-only in a subprocess so it does
not recurse into itself.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(os.environ.get("WP_AUDIT_COLLECTION_SMOKE") == "1",
                    reason="avoid recursive collection")
def test_core_collection_completes() -> None:
    env = os.environ.copy()
    env["WP_AUDIT_COLLECTION_SMOKE"] = "1"
    env.setdefault("OPENBLAS_NUM_THREADS", "1")
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests/core"],
        cwd=ROOT, capture_output=True, text=True, env=env, timeout=180,
    )
    # exit 0 = collected, exit 5 = no tests collected (should not happen)
    assert r.returncode in (0, 5), (
        f"collection failed (exit {r.returncode})\nSTDOUT:\n{r.stdout[-2000:]}\nSTDERR:\n{r.stderr[-2000:]}"
    )


@pytest.mark.skipif(os.environ.get("WP_AUDIT_COLLECTION_SMOKE") == "1",
                    reason="avoid recursive collection")
def test_full_suite_collection_completes() -> None:
    env = os.environ.copy()
    env["WP_AUDIT_COLLECTION_SMOKE"] = "1"
    env.setdefault("OPENBLAS_NUM_THREADS", "1")
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "tests/core", "tests/cog7", "tests/lab"],
        cwd=ROOT, capture_output=True, text=True, env=env, timeout=300,
    )
    assert r.returncode in (0, 5), (
        f"collection failed (exit {r.returncode})\nSTDOUT:\n{r.stdout[-2000:]}\nSTDERR:\n{r.stderr[-2000:]}"
    )
