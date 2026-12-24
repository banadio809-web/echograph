"""Small version-only probes for optional static-analysis executables."""

from __future__ import annotations

import subprocess


def probe_cli_version(binary: str, *, timeout_s: int = 5) -> str | None:
    """Return the first version line; never run target/plugin-controlled code."""
    try:
        result = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = (result.stdout or result.stderr or "").strip()
    return next((line.strip()[:200] for line in output.splitlines() if line.strip()), None)


__all__ = ["probe_cli_version"]