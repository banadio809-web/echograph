"""S4: single platform-resolved Cog7 runner configuration.

This module is the ONLY place that knows:
- where the echospider daemon binary lives (resolution order below),
- the local lab container names (env-overridable defaults),
- where the Docker binary lives (never a host-specific path).

Daemon resolution order (first hit wins):
  1. explicit argument
  2. env WP_AUDIT_ECHOSPIDER_BIN
  3. shutil.which("echospider")
  4. tools/echospider/bin/echospider[.exe] relative to the repo root
     (platform suffix; built from source -- see tools/echospider/README.md)
Missing daemon => resolve_daemon() returns None and callers record
"cog7: unavailable" in the summary; it must never crash the pipeline.

Container resolution: env WP_AUDIT_ECHOSPIDER_CONTAINER /
WP_AUDIT_ECHOSPIDER_DB_CONTAINER override the documented local-lab
defaults (eglab-wordpress-1 / eglab-db-1). Grep guard: the eglab- prefix
may appear ONLY here.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Mapping

DEFAULT_CONTAINER = "eglab-wordpress-1"
DEFAULT_DB_CONTAINER = "eglab-db-1"
CONTAINER_ENV = "WP_AUDIT_ECHOSPIDER_CONTAINER"
DB_CONTAINER_ENV = "WP_AUDIT_ECHOSPIDER_DB_CONTAINER"
DAEMON_ENV = "WP_AUDIT_ECHOSPIDER_BIN"
DOCKER_ENV = "WP_AUDIT_DOCKER_BIN"


def daemon_suffix() -> str:
    return ".exe" if sys.platform.startswith("win") else ""


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def bundled_daemon_path(root: Path | None = None) -> Path:
    base = root or repo_root()
    return base / "tools" / "echospider" / "bin" / ("echospider" + daemon_suffix())


def resolve_daemon(explicit: Path | str | None = None, *, env: Mapping[str, str] | None = None, root: Path | None = None) -> Path | None:
    """Return the first existing daemon candidate, or None if unavailable."""
    environ = os.environ if env is None else env
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_bin = environ.get(DAEMON_ENV, "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    which = shutil.which("echospider")
    if which:
        candidates.append(Path(which))
    candidates.append(bundled_daemon_path(root))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def daemon_status(explicit: Path | str | None = None, **kw) -> dict:
    found = resolve_daemon(explicit, **kw)
    if found is None:
        return {"status": "unavailable", "reason": "echospider daemon not found (set WP_AUDIT_ECHOSPIDER_BIN, put echospider on PATH, or build tools/echospider/daemon from source)", "daemon_path": None}
    return {"status": "available", "reason": "", "daemon_path": str(found)}


def resolve_container(explicit: str | None = None, *, env: Mapping[str, str] | None = None) -> str:
    environ = os.environ if env is None else env
    value = (explicit or "").strip() or environ.get(CONTAINER_ENV, "").strip()
    return value or DEFAULT_CONTAINER


def resolve_db_container(explicit: str | None = None, *, env: Mapping[str, str] | None = None) -> str:
    environ = os.environ if env is None else env
    value = (explicit or "").strip() or environ.get(DB_CONTAINER_ENV, "").strip()
    return value or DEFAULT_DB_CONTAINER


def resolve_docker_bin(explicit: str | None = None, *, env: Mapping[str, str] | None = None) -> str | None:
    environ = os.environ if env is None else env
    value = (explicit or "").strip() or environ.get(DOCKER_ENV, "").strip()
    if value:
        return value
    return shutil.which("docker")


def resolve_worker(explicit: Path | str | None = None, root: Path | None = None) -> Path:
    if explicit:
        return Path(explicit)
    base = root or repo_root()
    return base / "tools" / "echospider" / "workers" / "dist" / "worker.js"


__all__ = ["DEFAULT_CONTAINER", "DEFAULT_DB_CONTAINER", "CONTAINER_ENV",
           "DB_CONTAINER_ENV", "DAEMON_ENV", "DOCKER_ENV", "daemon_suffix",
           "repo_root", "bundled_daemon_path", "resolve_daemon",
           "daemon_status", "resolve_container", "resolve_db_container",
           "resolve_docker_bin", "resolve_worker"]
