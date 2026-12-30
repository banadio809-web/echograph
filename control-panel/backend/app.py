"""EchoGraph control-panel backend — wired to the real wp-audit-harness.

Run:  uvicorn app:app --host 0.0.0.0 --port $PORT      (Render)
      python app.py                                    (Windows app / local)

SCAN_MODE env: demo (default on Render) simulates cogs; harness shells out to
`python -m wp_audit_harness` and streams real stage progress over /ws/scans.
Auth: bearer token in x-token header, from env ECHOGRAPH_API_TOKEN.
The harness never probes live sites; real mode is fail-closed by design.
"""
import os, sys, json, time, asyncio, secrets, threading, subprocess, uuid
from pathlib import Path
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Header
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from typing import Literal
from pydantic import BaseModel, field_validator

TOKEN = os.environ.get("ECHOGRAPH_API_TOKEN", "")
SCAN_MODE = os.environ.get("SCAN_MODE", "harness" if Path(__file__).resolve().parents[2].joinpath("wp_audit_harness").exists() else "demo")
REPO = Path(__file__).resolve().parents[2]  # .../EchoGraph (control-panel/backend/app.py -> repo root)
def _ui_dir() -> Path:
    # Frozen (PyInstaller): __file__ may live inside the PYZ archive, so anchor
    # on sys._MEIPASS (the _internal/ dir) where datas were placed.
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        cp = Path(meipass) / "control-panel"
        if (cp / "index.html").exists():
            return cp
    here = Path(__file__).resolve().parent
    cand = here.parent
    if (cand / "index.html").exists():
        return cand
    if (here / "index.html").exists():
        return here
    return cand

UI_DIR = _ui_dir()

COGS = ["cog1", "cog2", "cog3", "cog4", "cog5", "cog6"]
ENGINE_FLAGS = {  # only real CLI flags (verified against wp_audit_harness/__main__.py)
    "echograph": "--run-echograph", "phpstan": "--run-phpstan", "psalm": "--run-psalm",
    "opengrep": "--run-opengrep", "semgrep": "--run-opengrep",  # semgrep runs via the OpenGrep/Semgrep bridge
    "phpworker": "--run-php-worker",
}
TROVE_DIR = Path(os.environ.get("TROVE_DIR", REPO / "var" / "echograph-trove"))
TROVE_INDEX = TROVE_DIR / "index.jsonl"

def trove_store(scan: dict):
    """Persist a finished scan to the trove (append-only JSONL). Survives restarts."""
    try:
        TROVE_DIR.mkdir(parents=True, exist_ok=True)
        rec = {k: scan.get(k) for k in ("id", "target", "target_type", "mode", "status", "out_dir",
                                        "stop_after", "triage_mode", "engines", "command", "summary", "run_receipt", "run_receipt_summary", "exit_code")}
        rec["findings_list"] = scan.get("findings_list", [])
        rec["findings"] = scan.get("findings", 0)
        rec["stored_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with open(TROVE_INDEX, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass

def trove_load() -> list:
    if not TROVE_INDEX.exists():
        return []
    out = []
    try:
        for line in TROVE_INDEX.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
    except Exception:
        pass
    return out

app = FastAPI(title="EchoGraph Control Panel API")

@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"
    if request.url.path in ("/", "/index.html") or request.url.path.endswith(".html"):
        response.headers["Cache-Control"] = "no-store"
    return response

scans: dict = {}
clients: list = []

def _is_loopback_only() -> bool:
    host = os.environ.get("HOST", "")
    return host in ("127.0.0.1", "::1", "localhost", "")

def auth_required() -> bool:
    """Token required unless loopback-only local use (desktop convenience)."""
    if TOKEN:
        return True
    return not _is_loopback_only()

def require_auth(x_token: str = ""):
    if auth_required():
        if not TOKEN:
            raise HTTPException(503, "Server misconfigured: ECHOGRAPH_API_TOKEN is required for network-exposed use")
        if not secrets.compare_digest(x_token, TOKEN):
            raise HTTPException(401, "Invalid or missing token (set ECHOGRAPH_API_TOKEN on the server)")

class EngineIn(BaseModel):
    id: str
    on: bool = True
    focus: list = []

class ScanIn(BaseModel):
    target: str
    target_type: Literal["plugin-dir", "plugin-zip"] = "plugin-dir"
    out_dir: str = "./wp_audit_out/run"
    mode: Literal["", "full", "quick", "decjan", "rest-api", "ajax", "shortcode", "file-ops", "database", "auth", "xss", "deserialization"] = "full"  # "" = custom (engine flags apply)
    stop_after: Literal["cog1", "cog2", "cog3", "cog4", "cog5", "cog6"] = "cog6"
    engines: list = []                        # EngineIn[] — recorded; flags only sent when mode is empty/custom
    triage_mode: Literal["mock", "adapter", "real"] = "real"  # real = CLI default, fail-closed
    # Divergence closure: bridge + Cog2 policy overrides forwarded to the CLI.
    prefer_php_bridge: bool = True
    require_php_bridge: bool = False
    allow_python_fallback: bool = True
    allow_tree_sitter_fallback: bool = False
    program_policy: str | None = None
    own_bounty: bool = False
    mvdp_index: str | None = None
    as_of: str | None = None
    max_tokens: int | None = None

    @field_validator("max_tokens")
    @classmethod
    def _check_tokens(cls, v):
        if v is not None and not (1 <= v <= 1000000):
            raise ValueError("max_tokens must be between 1 and 1000000")
        return v
    offline: bool = True

async def broadcast(msg: dict):
    for ws in list(clients):
        try: await ws.send_json(msg)
        except Exception:
            try: clients.remove(ws)
            except ValueError: pass

def build_command(scan: dict) -> list:
    # Frozen (PyInstaller): `python -m` doesn't exist — the exe re-dispatches
    # on --run-harness (see desktop/launcher.py).
    if getattr(sys, "frozen", False) or hasattr(sys, "_MEIPASS"):
        cmd = [sys.executable, "--run-harness"]
    else:
        cmd = [sys.executable, "-m", "wp_audit_harness"]
    t = scan["target_type"]
    cmd += [f"--{t}", scan["target"], "--out-dir", scan["out_dir"]]
    if scan["mode"]:
        cmd += ["--scan-mode", scan["mode"]]
    else:
        for e in scan.get("engines", []):
            if e.get("on") and e["id"] in ENGINE_FLAGS:
                cmd.append(ENGINE_FLAGS[e["id"]])
    if scan.get("offline", True):
        cmd.append("--offline")
    cmd += ["--launcher", "dashboard", "--stop-after", scan["stop_after"], "--triage-mode", scan["triage_mode"]]
    if scan.get("max_tokens"):
        cmd += ["--max-tokens", str(scan["max_tokens"])]
    if not scan.get("prefer_php_bridge", True):
        cmd.append("--no-php-bridge")
    if scan.get("require_php_bridge"):
        cmd.append("--require-php-bridge")
    if not scan.get("allow_python_fallback", True):
        cmd.append("--no-python-fallback")
    if scan.get("allow_tree_sitter_fallback"):
        cmd.append("--allow-tree-sitter-fallback")
    if scan.get("program_policy"):
        cmd += ["--program-policy", str(scan["program_policy"])]
    if scan.get("own_bounty"):
        cmd.append("--own-bounty")
    if scan.get("mvdp_index"):
        cmd += ["--mvdp-index", str(scan["mvdp_index"])]
    if scan.get("as_of"):
        cmd += ["--as-of", str(scan["as_of"])]
    return cmd

async def run_harness(scan):
    """Run the real pipeline as a subprocess; infer stage from output artifacts + stdout."""
    cmd = build_command(scan)
    scan["command"] = " ".join(cmd)
    await broadcast({"type": "event", "scan_id": scan["id"], "level": "info", "message": f"$ {' '.join(cmd)}"})
    stop_idx = COGS.index(scan["stop_after"]) if scan["stop_after"] in COGS else 5
    env = dict(os.environ); env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    proc = await asyncio.create_subprocess_exec(*cmd, cwd=str(REPO), env=env,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    async def pump():
        while True:
            line = await proc.stdout.readline()
            if not line: break
            text = line.decode("utf-8", "replace").rstrip("\n")
            if not text.strip(): continue
            low = text.lower()
            stage = scan.get("stage", 0)
            for i, c in enumerate(COGS):
                if c in low and i > stage and i <= stop_idx:
                    stage = i; scan["stage"] = i
                    await broadcast({"type": "stage", "scan_id": scan["id"], "stage": i, "cog": c})
                    break
            lvl = "warn" if ("warn" in low or "partial" in low) else ("err" if ("error" in low or "traceback" in low) else "info")
            await broadcast({"type": "event", "scan_id": scan["id"], "level": lvl, "message": text[:500]})
    await pump()
    rc = await proc.wait()
    out_dir = Path(scan["out_dir"])
    if not out_dir.is_absolute(): out_dir = REPO / out_dir
    summary_path = out_dir / "pipeline_summary.json"
    findings = []
    status = "completed" if rc == 0 else "failed"
    if summary_path.exists():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            scan["summary"] = {k: summary.get(k) for k in ("plugin_slug", "plugin_version", "triage_mode", "mock_warning", "contracts_digest", "stop_after", "counts", "artifacts", "degraded", "degraded_reasons", "degraded_label", "run_id", "launcher")}
            _receipt_path = out_dir / "run_receipt.json"
            scan["run_receipt"] = str(_receipt_path) if _receipt_path.exists() else (summary.get("artifacts") or {}).get("run_receipt")
            if _receipt_path.exists():
                try:
                    _r = json.loads(_receipt_path.read_text(encoding="utf-8"))
                    scan["run_receipt_summary"] = {"launcher": _r.get("launcher"), "degraded": _r.get("degraded"), "degraded_reasons": _r.get("degraded_reasons"), "status": _r.get("status"), "stages": _r.get("stages")}
                    scan["summary"]["degraded_reasons"] = _r.get("degraded_reasons") or scan["summary"].get("degraded_reasons")
                    scan["summary"]["degraded"] = _r.get("degraded")
                except Exception:
                    scan["run_receipt_summary"] = None
            chain_ok = (summary.get("receipt_chain") or {}).get("ok", True)
            if rc == 0 and chain_ok: status = "completed"
            elif rc == 0: status = "completed_partial"
            counts = summary.get("counts") or {}
            findings.append({"severity": "info", "title": f"Pipeline finished — receipt_chain ok={chain_ok}", "source": "pipeline_summary.json"})

            # Real Cog 4 findings: open_count + kills from cog4_summary.json.
            # (Per-path detail lives in gates.db; summary carries counts/engines.)
            cog4s = out_dir / "cog4" / "cog4_summary.json"
            if cog4s.exists():
                try:
                    c4 = json.loads(cog4s.read_text(encoding="utf-8"))
                    oc = c4.get("open_count", 0)
                    if oc:
                        engines = ", ".join(c4.get("engines_run") or [])
                        findings.append({"severity": "high",
                            "title": f"{oc} OPEN path(s) after Cog 4 gates (engines: {engines})",
                            "source": "cog4/cog4_summary.json"})
                    for gate, n in (c4.get("kills_by_gate") or {}).items():
                        findings.append({"severity": "info",
                            "title": f"{gate}: {n} path(s) killed (fail-closed gates)",
                            "source": "cog4/cog4_summary.json"})
                except Exception:
                    pass
            for k in ("echograph_candidates", "cog4_findings", "findings"):
                if k in counts: findings.append({"severity": "medium", "title": f"{k}: {counts[k]}", "source": "pipeline_summary.json:counts"})
            status = status if status != "failed" else ("completed_partial" if findings else "failed")
        except Exception as exc:
            findings.append({"severity": "high", "title": f"summary parse error: {exc}", "source": "backend"})
    scan.update(status=status, findings_list=findings, findings=len(findings))
    trove_store(scan)
    scan["exit_code"] = rc
    await broadcast({"type": "done", "scan_id": scan["id"], "status": status, "findings": findings, "exit_code": rc})

DEMO_EVENTS = [
 ("cog1", "info", "Intake opened target — canonicalizing source…"),
 ("cog2", "ok", "Eligibility: in scope."),
 ("cog3", "info", "Building PHP graph into SQLite…"),
 ("cog4", "ok", "EchoGraph candidate recorded (deduped → OPEN)."),
 ("cog5", "ok", "Triaged; unknowns parked for review."),
 ("cog6", "ok", "SARIF + JSONL exported."),
]
async def run_demo(scan):
    for cog, cls, msg in DEMO_EVENTS:
        if scan["status"] != "running": return
        scan["stage"] = COGS.index(cog)
        await broadcast({"type": "event", "scan_id": scan["id"], "cog": cog, "level": cls, "message": msg, "stage": scan["stage"]})
        await asyncio.sleep(1.0)
    scan.update(status="completed", findings=0, findings_list=[], run_receipt=None, run_receipt_summary={"demo": True, "note": "demo mode emits no canonical receipt"})
    trove_store(scan)
    await broadcast({"type": "done", "scan_id": scan["id"], "status": "completed", "findings": []})

@app.get("/health")
def health(): return {"status": "ok", "mode": SCAN_MODE, "auth": "required" if auth_required() else "loopback-open", "scans": len(scans)}

@app.post("/api/scans")
async def create_scan(body: ScanIn, x_token: str = Header("")):
    require_auth(x_token)
    sid = "EG-" + uuid.uuid4().hex[:6].upper()
    scan = {"id": sid, "target": body.target, "target_type": body.target_type, "mode": body.mode,
            "status": "running", "stage": 0, "findings": 0, "created": time.time(),
            "out_dir": body.out_dir, "stop_after": body.stop_after,
            "engines": [e.model_dump() for e in body.engines], "triage_mode": body.triage_mode,
            "max_tokens": body.max_tokens, "offline": body.offline,
            "prefer_php_bridge": body.prefer_php_bridge, "require_php_bridge": body.require_php_bridge,
            "allow_python_fallback": body.allow_python_fallback,
            "allow_tree_sitter_fallback": body.allow_tree_sitter_fallback,
            "program_policy": body.program_policy, "own_bounty": body.own_bounty,
            "mvdp_index": body.mvdp_index, "as_of": body.as_of}
    scans[sid] = scan
    # Remote deployments: confine target/out_dir to allow-rooted dirs if configured.
    # Loopback desktop use is free-form by design (core functionality).
    scan_roots = [Path(r) for r in os.environ.get("SCAN_ROOTS", "").split(os.pathsep) if r]
    if scan_roots and not _is_loopback_only():
        def _inside(path_str):
            rp = Path(path_str)
            rp = rp.resolve() if rp.is_absolute() else (REPO / rp).resolve()
            return any(rp == r.resolve() or r.resolve() in rp.parents for r in scan_roots)
        if not _inside(body.target) or not _inside(body.out_dir):
            scan.update(status="failed")
            await broadcast({"type": "done", "scan_id": sid, "status": "failed",
                             "findings": [{"severity": "high", "title": "Target/output outside allowed SCAN_ROOTS", "source": "backend"}]})
            return scan
    # validate target exists (fail fast, clear message — never launch a doomed subprocess)
    tp = Path(body.target)
    if not (tp.is_absolute() and tp.exists()) and not (REPO / tp).exists():
        scan.update(status="failed")
        await broadcast({"type": "done", "scan_id": sid, "status": "failed",
                         "findings": [{"severity": "high", "title": f"Target not found: {body.target}", "source": "backend"}]})
        return scan
    asyncio.create_task(run_harness(scan) if SCAN_MODE == "harness" else run_demo(scan))
    return scan

@app.get("/api/scans")
def list_scans(x_token: str = Header("")):
    require_auth(x_token); return list(scans.values())

@app.get("/api/scans/{sid}")
def get_scan(sid: str, x_token: str = Header("")):
    require_auth(x_token)
    if sid not in scans: raise HTTPException(404, "scan not found")
    return scans[sid]

@app.delete("/api/scans/{sid}")
def delete_scan(sid: str, x_token: str = Header("")):
    require_auth(x_token); scans.pop(sid, None); return {"deleted": sid}

@app.get("/api/trove")
def trove_list(x_token: str = Header("")):
    require_auth(x_token)
    return trove_load()

@app.get("/api/trove/{sid}")
def trove_get(sid: str, x_token: str = Header("")):
    require_auth(x_token)
    for rec in trove_load():
        if rec.get("id") == sid:
            return rec
    raise HTTPException(404, "scan not in trove")

@app.get("/api/trove/{sid}/diff/{other}")
def trove_diff(sid: str, other: str, x_token: str = Header("")):
    require_auth(x_token)
    recs = {r.get("id"): r for r in trove_load()}
    if sid not in recs or other not in recs:
        raise HTTPException(404, "one or both scans not in trove")
    def counts(r):
        return (r.get("summary") or {}).get("counts") or {}
    def titles(r):
        return {str(f.get("title","")) for f in (r.get("findings_list") or []) if f.get("severity")!="info"}
    a, b = recs[sid], recs[other]
    ca, cb = counts(a), counts(b)
    keys = sorted(set(ca) | set(cb))
    delta = {k: {"a": ca.get(k), "b": cb.get(k), "delta": (cb.get(k) or 0) - (ca.get(k) or 0)} for k in keys if isinstance(ca.get(k), int) or isinstance(cb.get(k), int)}
    return {"older": sid, "newer": other,
            "slug_a": (a.get("summary") or {}).get("plugin_slug"), "slug_b": (b.get("summary") or {}).get("plugin_slug"),
            "counts_delta": delta,
            "new_findings": sorted(titles(b) - titles(a)),
            "fixed_findings": sorted(titles(a) - titles(b)),
            "shared_findings": sorted(titles(a) & titles(b))}

@app.get("/api/trove/{sid}/artifacts/{name:path}")
def trove_artifact(sid: str, name: str, x_token: str = Header("")):
    require_auth(x_token)
    for rec in trove_load():
        if rec.get("id") == sid:
            base = Path(rec.get("out_dir") or "")
            if not base.is_absolute():
                base = REPO / base
            target = (base / name).resolve()
            if base.resolve() not in target.parents and target != base.resolve():
                raise HTTPException(403, "artifact path escapes scan output dir")
            if not target.is_file():
                raise HTTPException(404, "artifact not found")
            return FileResponse(target)
    raise HTTPException(404, "scan not in trove")

@app.websocket("/ws/scans")
async def ws(ws_: WebSocket):
    if auth_required():
        presented = ws_.query_params.get("token", "")
        if not TOKEN or not secrets.compare_digest(presented, TOKEN):
            await ws_.close(code=4401)
            return
    await ws_.accept(); clients.append(ws_)
    try:
        while True: await ws_.receive_text()
    except WebSocketDisconnect:
        if ws_ in clients: clients.remove(ws_)

@app.get("/")
def index(): return FileResponse(UI_DIR / "index.html")

@app.get("/app.js")
def js_file(): return FileResponse(UI_DIR / "app.js", media_type="application/javascript")

@app.get("/styles.css")
def css_file(): return FileResponse(UI_DIR / "styles.css", media_type="text/css")

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=port)