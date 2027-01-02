"""Regenerate the control-panel fixture run trees (out/ and out2/).

The committed snapshots under out/ and out2/ were replaced by this
generator (quick win): run it to rebuild them from the demo plugin.

    python control-panel/tests-fixture/generate-fixtures.py

out/  -- quick scan, offline (the fixture README's canonical command)
out2/ -- same scan with stop_after=cog4 (diff/rollup comparison target)
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLUGIN = HERE / "demo-plugin"


def _run(out_dir: Path, extra: list[str]) -> None:
    cmd = [
        sys.executable,
        "-m",
        "wp_audit_harness",
        "--plugin-dir",
        str(PLUGIN),
        "--out-dir",
        str(out_dir),
        "--offline",
        "--scan-mode",
        "quick",
        *extra,
    ]
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def main() -> int:
    _run(HERE / "out", [])
    _run(HERE / "out2", ["--stop-after", "cog4"])
    print("fixtures regenerated:", HERE / "out", HERE / "out2")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
