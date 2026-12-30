import json, os, subprocess, sys, time, urllib.request

ROOT = os.getcwd()
PORT = 18765
env = dict(os.environ, SCAN_MODE="harness", PORT=str(PORT))
proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.app:app", "--host", "127.0.0.1", "--port", str(PORT)],
                        cwd=os.path.join(ROOT, "control-panel"), env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def call(method, path, body=None):
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())
try:
    for _ in range(30):
        try:
            print("HEALTH", call("GET", "/health")); break
        except Exception:
            time.sleep(1)
    payload = {
        "target": os.path.join(ROOT, "control-panel/tests-fixture/demo-plugin"),
        "target_type": "plugin-dir",
        "out_dir": os.path.join(ROOT, "control-panel/tests-fixture/out"),
        "mode": "quick", "stop_after": "cog4", "triage_mode": "mock", "offline": True,
    }
    print("CREATE", call("POST", "/api/scans", payload))
    for _ in range(24):
        time.sleep(10)
        scans = call("GET", "/api/scans")
        s = scans[0] if scans else {}
        print("STATUS", s.get("status"), "findings=", s.get("findings"))
        if s.get("status") in ("completed", "completed_partial", "failed"):
            print("SUMMARY_KEYS", list((s.get("summary") or {}).keys()))
            print("COUNTS", (s.get("summary") or {}).get("counts"))
            print("FINDINGS", s.get("findings_list"))
            break
finally:
    proc.terminate()
print("VERIFY_DONE")