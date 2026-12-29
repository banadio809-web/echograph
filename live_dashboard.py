#!/usr/bin/env python
"""Live dashboard for wp-audit-harness test rounds.

Reads master_meta.json and master_run_*.log from the test rounds output root
and serves an auto-updating HTML dashboard showing real-time progress across
all plugin × mode combinations.

Usage:
    python live_dashboard.py <output_root> [--port 8080] [--refresh 5]

Then open http://localhost:8080 in your browser.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from flask import Flask, jsonify, render_template_string
except ImportError:
    Flask = None  # type: ignore[assignment]


APP = Flask(__name__) if Flask else None  # type: ignore[assignment]

OUTPUT_ROOT: Path | None = None
REFRESH_SECONDS = 5

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>wp-audit-harness — Live Test Round Dashboard</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; background: #f5f5f7; color: #1d1d1f; }
  header { background: #1d1d1f; color: #fff; padding: 16px 24px; }
  header h1 { margin: 0; font-size: 18px; font-weight: 600; }
  header .subtitle { margin-top: 4px; font-size: 13px; opacity: 0.8; }
  .container { max-width: 1400px; margin: 0 auto; padding: 20px 24px; }
  .stats { display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }
  .stat-card { background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); flex: 1; min-width: 150px; }
  .stat-card .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 6px; }
  .stat-card .value { font-size: 32px; font-weight: 700; }
  .stat-card .value.ok { color: #34c759; }
  .stat-card .value.fail { color: #ff3b30; }
  .stat-card .value.run { color: #0984e3; }
  .stat-card .value.skip { color: #ff9500; }
  .progress-wrap { background: #fff; border-radius: 12px; padding: 16px 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-bottom: 24px; }
  .progress-wrap .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 8px; }
  .progress-bar { height: 8px; background: #e5e5ea; border-radius: 4px; overflow: hidden; }
  .progress-fill { height: 100%; background: #007aff; width: 0%; transition: width 0.3s ease; }
  .progress-text { font-size: 13px; margin-top: 6px; color: #1d1d1f; }
  .table-wrap { background: #fff; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); overflow: hidden; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e5e5ea; }
  th { background: #f2f2f7; font-weight: 600; color: #1d1d1f; position: sticky; top: 0; z-index: 1; }
  tr:hover { background: #f9f9f9; }
  tr.completed { background: #f0fdf4; }
  tr.failed { background: #fdf2f2; }
  tr.running { background: #eef4ff; }
  tr.skipped { background: #fff3e0; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; }
  .badge-ok { background: #e7f7ea; color: #2e7d32; }
  .badge-fail { background: #fdecea; color: #c62828; }
  .badge-run { background: #e3f2fd; color: #1565c0; }
  .badge-skip { background: #fff3e0; color: #ef6c00; }
  .log-wrap { background: #fff; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); margin-top: 24px; overflow: hidden; }
  .log-wrap .label { font-size: 12px; color: #86868b; text-transform: uppercase; letter-spacing: 0.5px; padding: 12px 16px; border-bottom: 1px solid #e5e5ea; display: flex; justify-content: space-between; align-items: center; }
  .log-content { font-family: 'Menlo', 'Monaco', monospace; font-size: 11px; line-height: 1.4; padding: 12px 16px; max-height: 300px; overflow-y: auto; background: #1e1e1e; color: #d4d4d4; }
  .log-line { white-space: pre-wrap; margin: 0; padding: 2px 0; }
  .log-info { color: #9cdcfe; }
  .log-warn { color: #ce9178; }
  .log-error { color: #f48771; }
  .log-success { color: #b5cea8; }
  .refresh-indicator { font-size: 11px; color: #86868b; }
</style>
</head>
<body>
<header>
  <h1>wp-audit-harness — Live Test Round Dashboard</h1>
  <div class="subtitle">Real-time progress across all plugin × mode scan combinations</div>
</header>
<div class="container">
  <div class="stats">
    <div class="stat-card"><div class="label">Total combinations</div><div class="value" id="stat-total">0</div></div>
    <div class="stat-card"><div class="label">Completed</div><div class="value ok" id="stat-completed">0</div></div>
    <div class="stat-card"><div class="label">Running</div><div class="value run" id="stat-running">0</div></div>
    <div class="stat-card"><div class="label">Failed</div><div class="value fail" id="stat-failed">0</div></div>
    <div class="stat-card"><div class="label">Skipped</div><div class="value skip" id="stat-skipped">0</div></div>
  </div>

  <div class="progress-wrap">
    <div class="label">Overall progress</div>
    <div class="progress-bar"><div class="progress-fill" id="progress-fill"></div></div>
    <div class="progress-text" id="progress-text">0 / 0 (0%)</div>
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th style="width: 22%;">Plugin</th>
          <th style="width: 14%;">Mode</th>
          <th style="width: 10%;">Status</th>
          <th style="width: 12%;">Exit code</th>
          <th style="width: 12%;">Duration (s)</th>
          <th style="width: 18%;">Start time</th>
          <th style="width: 14%;">End time</th>
          <th style="width: 10%;">Findings</th>
        </tr>
      </thead>
      <tbody id="runs-table-body">
        <!-- rows injected by JS -->
      </tbody>
    </table>
  </div>

  <div class="log-wrap">
    <div class="label">Live master log <span class="refresh-indicator" id="refresh-indicator">refreshing every 5s</span></div>
    <div class="log-content" id="log-content">
      <!-- log lines injected by JS -->
    </div>
  </div>
</div>

<script>
const REFRESH_MS = {{ refresh_ms }};
let lastLogLine = 0;

async function fetchJson(path) {
  const res = await fetch(path);
  if (!res.ok) return null;
  return res.json();
}

async function update() {
  const meta = await fetchJson('/api/meta');
  const log = await fetchJson('/api/log');

  if (meta) {
    document.getElementById('stat-total').textContent = meta.total || 0;
    document.getElementById('stat-completed').textContent = meta.completed || 0;
    document.getElementById('stat-running').textContent = meta.running || 0;
    document.getElementById('stat-failed').textContent = meta.failed || 0;
    document.getElementById('stat-skipped').textContent = meta.skipped || 0;

    const total = meta.total || 1;
    const done = (meta.completed || 0) + (meta.failed || 0) + (meta.skipped || 0);
    const pct = Math.round((done / total) * 100);
    document.getElementById('progress-fill').style.width = pct + '%';
    document.getElementById('progress-text').textContent = done + ' / ' + total + ' (' + pct + '%)';

    const tbody = document.getElementById('runs-table-body');
    tbody.innerHTML = '';
    (meta.runs || []).forEach(r => {
      const tr = document.createElement('tr');
      const status = r.completed ? 'completed' : (r.exit_code === null ? 'running' : 'failed');
      if (!r.completed && r.exit_code === null) tr.className = 'running';
      else if (r.completed) tr.className = 'completed';
      else tr.className = 'failed';

      let badge = '<span class="badge badge-ok">OK</span>';
      if (!r.completed && r.exit_code === null) badge = '<span class="badge badge-run">RUNNING</span>';
      else if (r.completed === false) badge = '<span class="badge badge-fail">FAIL</span>';
      else if (r.skipped) badge = '<span class="badge badge-skip">SKIP</span>';

      const findings = r.cog6_findings !== undefined ? r.cog6_findings : (r.survivors_count !== undefined ? r.survivors_count : '-');

      tr.innerHTML = `
        <td>${escapeHtml(r.plugin_slug || '-')}</td>
        <td>${escapeHtml(r.scan_mode || '-')}</td>
        <td>${badge}</td>
        <td>${r.exit_code !== undefined ? r.exit_code : '-'}</td>
        <td>${r.duration_seconds !== undefined ? r.duration_seconds : '-'}</td>
        <td>${escapeHtml(r.start_time || '-')}</td>
        <td>${escapeHtml(r.end_time || '-')}</td>
        <td>${findings}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  if (log && log.lines) {
    const content = document.getElementById('log-content');
    const lines = log.lines.slice(-200);
    content.innerHTML = lines.map(l => {
      const cls = l.includes('ERROR') ? 'log-error' : (l.includes('WARN') ? 'log-warn' : (l.includes('OK') ? 'log-success' : 'log-info')));
      return `<div class="log-line ${cls}">${escapeHtml(l)}</div>`;
    }).join('');
    content.scrollTop = content.scrollHeight;
  }
}

function escapeHtml(text) {
  if (!text) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

setInterval(update, REFRESH_MS);
update();
</script>
</body>
</html>
"""


def _load_meta() -> dict[str, Any]:
    """Load master_meta.json from the output root."""
    if OUTPUT_ROOT is None:
        return {}
    meta_files = sorted(OUTPUT_ROOT.glob("master_meta_*.json"))
    if not meta_files:
        return {}
    latest = meta_files[-1]
    try:
        data = json.loads(latest.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError):
        return {}
    runs = data.get("runs", []) or []
    completed = sum(1 for r in runs if r.get("completed"))
    failed = sum(1 for r in runs if not r.get("completed") and r.get("exit_code") not in (None, 0))
    running = sum(1 for r in runs if r.get("exit_code") is None and not r.get("completed"))
    skipped = sum(1 for r in runs if r.get("skipped") or (not r.get("completed") and r.get("exit_code") is None and failed == 0))
    # Better running estimate: exit_code None and not completed
    running = sum(1 for r in runs if r.get("exit_code") is None and not r.get("completed"))
    return {
        "total": data.get("total_combinations", 0),
        "completed": completed,
        "failed": failed,
        "running": running,
        "skipped": data.get("skipped_count", 0),
        "runs": runs,
        "timestamp": data.get("timestamp", ""),
    }


def _load_log() -> dict[str, Any]:
    """Load recent lines from the master run log."""
    if OUTPUT_ROOT is None:
        return {"lines": []}
    log_files = sorted(OUTPUT_ROOT.glob("master_run_*.log"))
    if not log_files:
        return {"lines": []}
    latest = log_files[-1]
    try:
        lines = latest.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return {"lines": []}
    return {"lines": lines}


if APP is not None:

    @APP.route("/")
    def index():
        return render_template_string(DASHBOARD_HTML, refresh_ms=REFRESH_SECONDS * 1000)

    @APP.route("/api/meta")
    def api_meta():
        return jsonify(_load_meta())

    @APP.route("/api/log")
    def api_log():
        return jsonify(_load_log())

    def run_server(host: str = "127.0.0.1", port: int = 8080) -> None:
        APP.run(host=host, port=port, debug=False, threaded=True)
else:
    def run_server(host: str = "127.0.0.1", port: int = 8080) -> None:
        raise RuntimeError("Flask is not installed. Install it with: pip install flask")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live dashboard for wp-audit-harness test rounds")
    parser.add_argument("output_root", help="Root directory of test round outputs")
    parser.add_argument("--port", type=int, default=8080, help="Port to serve the dashboard on")
    parser.add_argument("--refresh", type=int, default=5, help="Auto-refresh interval in seconds")
    args = parser.parse_args()

    global OUTPUT_ROOT, REFRESH_SECONDS
    OUTPUT_ROOT = Path(args.output_root)
    REFRESH_SECONDS = args.refresh

    if not OUTPUT_ROOT.is_dir():
        print(f"ERROR: {OUTPUT_ROOT} is not a directory", file=__import__("sys").stderr)
        return 1

    if APP is None:
        print("ERROR: Flask is not installed. Install it with: pip install flask", file=__import__("sys").stderr)
        return 1

    print(f"Live dashboard serving on http://127.0.0.1:{args.port}")
    print(f"Reading from: {OUTPUT_ROOT}")
    print(f"Refresh interval: {args.refresh}s")
    print("Press Ctrl+C to stop.")
    run_server(port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
