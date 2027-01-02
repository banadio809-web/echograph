# EchoGraph — installable Windows application

## What you get
- `dist/EchoGraph/EchoGraph.exe` — portable native app (double-click; no Python needed)
- `dist/EchoGraph-Setup-1.0.0.exe` — Inno Setup installer (Start-menu + optional desktop shortcut, uninstaller)

The app starts the local FastAPI backend on `127.0.0.1:8765` and opens the new
Temodar-style audit workspace in a native Edge WebView2 window, pre-configured to run
**real harness scans** (`SCAN_MODE=harness`). The original interface remains at
`/classic`. If WebView2 is unavailable it falls back to your default browser.

## Build it yourself
```powershell
powershell -ExecutionPolicy Bypass -File control-panel/desktop/build.ps1
```
Requires: Python 3.11+, `pip install pyinstaller fastapi "uvicorn[standard]" pywebview pillow`.
For the Setup.exe installer you additionally need Inno Setup 6 (`ISCC.exe` on PATH,
from https://jrsoftware.org/isdl.php) — the portable exe builds without it.

## How it's wired (no simulation when a backend is configured)
- UI `POST /api/scans` → backend `build_command()` → `python -m wp_audit_harness ...`
  with only real CLI flags (`--plugin-dir/--plugin-zip`, `--scan-mode`, `--run-psalm`,
  `--run-opengrep`, `--run-phpstan`, `--run-echograph`, `--run-php-worker`,
  `--stop-after`, `--triage-mode`, `--max-tokens`, `--offline`).
- Progress streams back over `/ws/scans` (stage + stdout lines); on completion the
  backend reads `pipeline_summary.json` + `cog4/cog4_summary.json` for real counts
  (OPEN paths, kills by gate, receipt chain) and sends them as findings.
- Verified end-to-end: quick scan of `control-panel/tests-fixture/demo-plugin`
  reported `1 OPEN path(s) after Cog 4 gates`, `G0: 1 killed`, receipt_chain ok.

Honest notes: `--scan-mode` overrides engine flags/stop-after/tokens in the real CLI
(the command preview says so). Semgrep runs via the OpenGrep bridge (`--run-opengrep`);
CPG has no flag and is preset-controlled. Mock triage is never treated as findings.