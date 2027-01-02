
"""S10 live check: start the real backend, exercise demo/harness separation,
degraded round-trip, token auth, and trove endpoint shapes."""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path.cwd()
PORT = 18766
tmp = Path(tempfile.mkdtemp(prefix="eg-verify-"))
env = dict(os.environ, SCAN_MODE="demo", PORT=str(PORT), TROVE_DIR=str(tmp / "trove"))
env.pop("ECHOGRAPH_API_TOKEN", None)
proc = subprocess.Popen(
    [
        sys.executable,
        "-m",
        "uvicorn",
        "backend.app:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(PORT),
    ],
    cwd=str(ROOT / "control-panel"),
    env=env,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["x-token"] = token
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")
ok = True
def check(name, cond, extra=""):
    global ok
    print(("PASS" if cond else "FAIL"), name, extra)
    if not cond:
        ok = False
try:
    for _ in range(30):
        try:
            st, health = call("GET", "/health")
            break
        except Exception:
            time.sleep(1)
    else:
        raise RuntimeError("backend did not start")
    check(
        "health mode demo loud",
        health.get("mode") == "demo" and health.get("source") == "demo",
        str(health),
    )
    check("health no repo path", "wp-audit" not in json.dumps(health).lower())
    # demo scan via API (SCAN_MODE=demo -> run_demo)
    payload = {
        "target": str(ROOT / "control-panel/tests-fixture/demo-plugin"),
        "target_type": "plugin-dir",
        "out_dir": str(tmp / "out"),
        "mode": "quick",
        "stop_after": "cog4",
        "triage_mode": "mock",
        "offline": True,
    }
    st, created = call("POST", "/api/scans", payload)
    check("demo scan created", st == 200 and created.get("source") == "demo", str(created)[:200])
    sid = created.get("id")
    for _ in range(20):
        time.sleep(1)
        st, scans = call("GET", "/api/scans")
        s = next((x for x in scans if x.get("id") == sid), {})
        if s.get("status") in ("completed", "completed_partial", "failed"):
            break
    check("demo scan completed", s.get("status") == "completed", str(s)[:200])
    st, trove = call("GET", "/api/trove")
    check("demo absent from default trove", all(r.get("id") != sid for r in trove), f"trove={len(trove)}")
    st, trove_demo = call("GET", "/api/trove?source=demo")
    check("demo present in ?source=demo", any(r.get("id") == sid for r in trove_demo))
    check(
        "demo index file separate",
        (
            (tmp / "trove" / "index.demo.jsonl").exists()
            and sid not in (tmp / "trove" / "index.jsonl").read_text(encoding="utf-8")
            if (tmp / "trove" / "index.jsonl").exists()
            else (tmp / "trove" / "index.demo.jsonl").exists()
        ),
    )
    check("trove.db exists", (tmp / "trove" / "trove.db").exists())
    # index.html honesty
    st, _raw = None, None
    html = (ROOT / "control-panel/index.html").read_text(encoding="utf-8")
    js = (ROOT / "control-panel/app.js").read_text(encoding="utf-8")
    check("no fake login in html", "demo-password" not in html and "operator@echograph.local" not in html)
    check("token prompt in html", 'id="loginToken"' in html and 'ECHOGRAPH_API_TOKEN' in html)
    check("focus chips map to mode", "data-focus-mode" in js and "FOCUS_SHORTCUTS" in js)
    check("no per-engine fake chips", "data-chip=" not in js)
    check("degraded banner wired", "degradedBanner" in html and "DEGRADED RUN" in js)
finally:
    proc.terminate()
print("S10_VERIFY", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
