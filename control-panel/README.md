# EchoGraph Control Panel

Epic operator UI for the wp-audit-harness (Cog 1–6): sign-in, dashboard
stats, customizable scan builder, live watch (pipeline + event stream +
emerging findings), scan history and settings.

## Run locally (UI only, demo mode)
Open `index.html` via any static server, e.g. in the workspace browser.
Demo mode simulates scans in-browser and persists them to localStorage —
no backend needed to explore the design.

## Run on Render (Blueprint)
1. Push this repo to GitHub.
2. Render → New → Blueprint → select repo. It reads `render.yaml`:
   a Python web service running `backend/app.py` (FastAPI + uvicorn),
   health check at `/health`.
3. Set env var `ECHOGRAPH_API_TOKEN` in the Render dashboard (sync:false —
   never commit it). `SCAN_MODE=demo` simulates cogs; the UI also works
   stand-alone without it.

## Wire the real harness (next milestone)
In `backend/app.py`, `run_demo()` is the seam: replace it with a
subprocess call to:
```
python -m wp_audit_harness --plugin-dir <target> --out-dir <out> --offline --stop-after cog6
```
stream its stdout/stage progress over `/ws/scans`, and parse
`cog4/echograph_summary.json` for findings. Set `SCAN_MODE=harness`
when targets are mounted (e.g. a Render persistent disk).

## API contract
- `GET  /health` → {status, mode, scans}
- `POST /api/scans` (header `x-token`) → creates a scan, streams events
- `GET  /api/scans` / `GET /api/scans/{id}`
- `WS   /ws/scans` → {type:event|done, cog, level, message, stage}
