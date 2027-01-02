# EchoGraph Control Panel

Temodar-inspired operator UI for the wp-audit-harness (Cog 1–6): a dark
sidebar workspace, dashboard KPIs, customizable audit builder, live pipeline
and event stream, persistent history, evidence vault, version diffs, and
backend settings. The original panel remains available as a classic fallback.

## Classic UI only (demo mode)
Open `index.html` via any static server to explore the original panel's
browser-simulated demo. This is not the new GUI and does not run the harness.
For the new GUI and real scans, use the backend instructions below.

## Run on Render (Blueprint)
1. Push this repo to GitHub.
2. Render → New → Blueprint → select repo. It reads `render.yaml`:
   a Python web service running `backend/app.py` (FastAPI + uvicorn),
   health check at `/health`.
3. Set env var `ECHOGRAPH_API_TOKEN` in the Render dashboard (sync:false —
   never commit it). `SCAN_MODE=demo` simulates cogs; use `SCAN_MODE=harness`
   for real local audits. The new GUI defaults to the same-origin backend.

## Run the new GUI locally
Start the backend from `control-panel/`:
```
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8765
```
Open `http://127.0.0.1:8765/` (or `/gui`). The GUI defaults to the same
origin, so a local backend is used automatically. `/classic` keeps the original
control panel available. The desktop launcher and PyInstaller spec include the
new `gui.html`, `gui.js`, and `gui.css` assets.

For Windows paths such as `C:\...` or `D:\...`, run the backend with Windows
Python. WSL only sees drives mounted inside WSL; an unmounted `D:` drive is not
accessible to a WSL-hosted backend. The live desktop setup uses `C:\Python314\python.exe`.

## Real harness bridge
`backend/app.py` launches the real pipeline with an argument list:
```
python -m wp_audit_harness --plugin-dir <target> --out-dir <out> --offline --stop-after cog6
```
Use `--plugin-zip` for one ZIP target. The GUI's **ZIP folder / repo (batch)**
option accepts a directory containing immediate `*.zip` files (maximum 100,
configurable per run). It runs each ZIP as a separate real single-plugin CLI
subprocess under `plugin-0001`, `plugin-0002`, … and writes an aggregate
`batch_summary.json`; it does not pass a multi-plugin folder to Cog 1. The
classic panel's `repo` target is accepted as an alias for the same behavior.
`SCAN_MODE=harness` enables real scans; `SCAN_MODE=demo` is explicitly simulated
and its records are kept separate. The GUI submits `POST /api/scans`, reconciles state through `/ws/scans` and
polling, and reads persistent records from `/api/trove`. It never silently
falls back to fake scan results when a backend is configured.

The Vault artifact view calls `GET /api/trove/{id}/artifact-list` and downloads
files through the existing confined `GET /api/trove/{id}/artifacts/{name}` route.
Receipts, degraded coverage, mock-triage warnings, and open paths remain visible
instead of being presented as automatic proof.

## API contract
- `GET  /health` → {status, mode, scans}
- `POST /api/scans` (header `x-token`) → creates a scan, streams events;
  `target_type` is `plugin-dir`, `plugin-zip`, or `zip-folder` (`repo` alias),
  with `max_plugins` bounding batch size
- `GET  /api/scans` / `GET /api/scans/{id}`
- `GET  /api/trove` / `GET /api/trove/{id}` / `GET /api/trove/{a}/diff/{b}`
- `GET  /api/trove/{id}/artifact-list`
- `GET  /api/trove/{id}/artifacts/{name}` (confined to the scan output directory)
- `WS   /ws/scans` → {type:event|done, cog, level, message, stage}
