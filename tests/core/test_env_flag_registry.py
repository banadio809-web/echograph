"""Registry guard: every WP_AUDIT_* literal in the Python sources must be
registered in wp_audit_harness.scan_modes.KNOWN_ENV_FLAGS, so the flag
surface stays searchable in one place (scan_modes.ALL_ENV_FLAGS).

Docs (markdown) are excluded on purpose: they may mention flags without
registering them; only code literals count.
"""
from __future__ import annotations

import re
from pathlib import Path

from wp_audit_harness.scan_modes import ALL_ENV_FLAGS

ROOT = Path(__file__).resolve().parents[2]
FLAG_RE = re.compile(r"WP_AUDIT_[A-Z0-9_]+")

SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor", ".venv", "wp_audit_out"}


def _source_flags() -> set[str]:
    flags: set[str] = set()
    for path in ROOT.rglob("*.py"):
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        flags.update(FLAG_RE.findall(text))
    return flags


def test_all_env_flags_registered():
    missing = sorted(_source_flags() - set(ALL_ENV_FLAGS))
    assert not missing, (
        "WP_AUDIT_* flags used in code but not registered in "
        "wp_audit_harness.scan_modes.KNOWN_ENV_FLAGS: " + ", ".join(missing)
    )


def test_registry_has_no_duplicates():
    assert len(ALL_ENV_FLAGS) == len(set(ALL_ENV_FLAGS))
