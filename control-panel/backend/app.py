"""EchoGraph control-panel backend — wired to the real wp-audit-harness.

Run:  uvicorn app:app --host 0.0.0.0 --port $PORT      (Render)
      python app.py                                    (Windows app / local)

SCAN_MODE env: demo (default on Render) simulates cogs; harness shells out to
`python -m wp_audit_harness` and streams real stage progress over /ws/scans.
Auth: bearer token in x-token header, from env ECHOGRAPH_API_TOKEN.
Network binds (HOST/--host not loopback) fail closed with 503 until a token
is set; only an explicit loopback bind is token-free (desktop use).
The harness never probes live sites; real mode is fail-closed by design.
"""
import os, sys, json, time, asyncio, secrets, sqlite3, threading, subprocess, uuid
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
TROVE_DEMO_INDEX = TROVE_DIR / "index.demo.jsonl"
TROVE_DB = TROVE_DIR / "trove.db"
# S10: demo scans are never history. The SQLite index carries a source column
# (demo|harness); /api/trove defaults to harness-only so a demo deploy can
# never seed the real trove. JSONL files remain the export/backup record.
TROVE_SOURCES = ("harness", "demo")

def receipt_status_for(out_dir, stored_status=None):
    """S7: truthful run_receipt status for the dashboard.

    Recomputes the stage_chain verification from disk (real recomputation,
    never inferred from presence). Rows produced before S7 carry no
    receipt_status field: they render "unknown" and are never shown as
    verified. A stored status is used only when the run dir no longer
    exists to recompute from; a missing/broken file on disk wins.
    """
    from pathlib import Path as _P
    base = _P(out_dir) if out_dir else None
    if base is not None and not base.is_absolute():
        base = REPO / base
    if base is not None and (base / "run_receipt.json").is_file():
        try:
            if str(REPO) not in sys.path:
                sys.path.insert(0, str(REPO))
            from wp_audit_harness.run_receipt import load_receipt_status as _lrs
            manifest = None
            mp = base / "run_manifest.json"
            if mp.is_file():
                try:
                    manifest = json.loads(mp.read_text(encoding="utf-8"))
                except Exception:
                    manifest = None
            return _lrs(base, manifest)
        except Exception as exc:
            return {"present": True, "verified": False, "status": "broken",
                    "broken_at": None, "chain_entries": 0,
                    "reason": "receipt verification failed: " + str(exc)}
    if isinstance(stored_status, dict) and stored_status.get("status"):
        return stored_status
    if base is not None and (base / "run_receipt.json").exists():
        return {"present": True, "verified": False, "status": "broken",
                "broken_at": None, "chain_entries": 0,
                "reason": "run_receipt.json unparseable or unreadable"}
    return {"present": False, "verified": False, "status": "unknown",
            "broken_at": None, "chain_entries": 0,
            "reason": "no receipt_status recorded for this historical scan; verification unknown"}


def _trove_db_conn():
    TROVE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(TROVE_DB))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        "id TEXT PRIMARY KEY, source TEXT NOT NULL, stored_at TEXT NOT NULL, payload_json TEXT NOT NULL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_source_stored ON scans(source, stored_at DESC)")
    return conn


def _trove_index_path(source: str) -> Path:
    return TROVE_DEMO_INDEX if source == "demo" else TROVE_INDEX


def _trove_record(source: str, scan: dict) -> dict:
    rec = {k: scan.get(k) for k in ("id", "target", "target_type", "mode", "status", "out_dir",
                                    "stop_after", "triage_mode", "engines", "command", "summary",
                                    "run_receipt", "run_receipt_summary", "run_receipt_status", "exit_code",
                                    "findings_paths")}
    if "run_receipt_status" not in rec or not rec.get("run_receipt_status"):
        rec["run_receipt_status"] = receipt_status_for(rec.get("out_dir"))
    rec["source"] = source
    rec["findings_list"] = scan.get("findings_list", [])
    rec["findings"] = scan.get("findings", 0)
    rec["stored_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return rec


def trove_store(scan: dict):
    """Persist a finished scan: JSONL export + SQLite index (dual-write).

    S10: the demo/harness source is part of the record. Demo scans go to
    index.demo.jsonl and source='demo' rows only; they never enter the
    harness index or the default /api/trove listing.
    """
    try:
        TROVE_DIR.mkdir(parents=True, exist_ok=True)
        source = scan.get("source") if scan.get("source") in TROVE_SOURCES else SCAN_MODE
        if source not in TROVE_SOURCES:
            source = "harness"
        rec = _trove_record(source, scan)
        with open(_trove_index_path(source), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        conn = _trove_db_conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO scans(id, source, stored_at, payload_json) VALUES (?, ?, ?, ?)",
                (rec["id"], source, rec["stored_at"], json.dumps(rec)),
            )
            conn.commit()
        finally:
            conn.close()
        return rec
    except Exception:
        return None


def _trove_backfill_from_jsonl() -> None:
    """One-time migration: index any JSONL rows not yet in SQLite.

    Rows without a source field predate S10; they were harness rows (demo was
    indistinguishable, which is exactly the S10 bug) — but a row whose
    run_receipt_summary says demo:True is demoted to the demo source so it
    cannot masquerade as history.
    """
    try:
        conn = _trove_db_conn()
        try:
            have = {r[0] for r in conn.execute("SELECT id FROM scans")}
            for path, default_source in ((TROVE_INDEX, "harness"), (TROVE_DEMO_INDEX, "demo")):
                if not path.exists():
                    continue
                for line in path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    rid = rec.get("id")
                    if not rid or rid in have:
                        continue
                    src = rec.get("source") if rec.get("source") in TROVE_SOURCES else default_source
                    if isinstance(rec.get("run_receipt_summary"), dict) and rec["run_receipt_summary"].get("demo"):
                        src = "demo"
                    rec.setdefault("stored_at", "")
                    conn.execute(
                        "INSERT OR IGNORE INTO scans(id, source, stored_at, payload_json) VALUES (?, ?, ?, ?)",
                        (rid, src, str(rec.get("stored_at") or ""), json.dumps(rec)),
                    )
                    have.add(rid)
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def _trove_enrich(rec: dict) -> dict:
    # S7/S10 normalization applied on read: receipt status + degraded fields
    # are carried through, never invented as verified/clean.
    if not isinstance(rec.get("run_receipt_status"), dict):
        if rec.get("run_receipt_status") is not None:
            rec["run_receipt_status"] = {"present": False, "verified": False, "status": "unknown",
                                         "broken_at": None, "chain_entries": 0,
                                         "reason": "stored receipt status malformed; verification unknown"}
        else:
            stored = (rec.get("run_receipt_summary") or {}).get("receipt_status") if isinstance(rec.get("run_receipt_summary"), dict) else None
            rec["run_receipt_status"] = receipt_status_for(rec.get("out_dir"), stored)
    if isinstance(rec.get("run_receipt_summary"), dict) and "receipt_status" not in rec["run_receipt_summary"]:
        rec["run_receipt_summary"]["receipt_status"] = rec["run_receipt_status"]
    summary = rec.get("summary") if isinstance(rec.get("summary"), dict) else {}
    if "degraded" not in summary and isinstance(rec.get("run_receipt_summary"), dict):
        summary["degraded"] = rec["run_receipt_summary"].get("degraded")
    if "degraded_reasons" not in summary and isinstance(rec.get("run_receipt_summary"), dict):
        summary["degraded_reasons"] = rec["run_receipt_summary"].get("degraded_reasons")
    rec["summary"] = summary
    return rec


def trove_load(source: str = "harness", limit: int | None = None) -> list:
    """Indexed trove read (S10): SQLite query instead of full JSONL parse.

    Falls back to the JSONL export only when the DB is unavailable/empty of
    rows for the source (e.g. a fresh deploy before the first store).
    """
    if source not in TROVE_SOURCES:
        source = "harness"
    try:
        _trove_backfill_from_jsonl()
        conn = _trove_db_conn()
        try:
            q = "SELECT payload_json FROM scans WHERE source = ? ORDER BY stored_at DESC, rowid DESC"
            params: list = [source]
            if limit is not None:
                q += " LIMIT ?"
                params.append(int(limit))
            rows = conn.execute(q, params).fetchall()
        finally:
            conn.close()
        if rows:
            return [_trove_enrich(json.loads(r[0])) for r in rows]
    except Exception:
        pass
    path = _trove_index_path(source)
    if not path.exists():
        return []
    out = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
    except Exception:
        pass
    out = [_trove_enrich(r) for r in out if isinstance(r, dict)]
    out.reverse()  # newest last in file -> newest first, matching the index
    return out[:limit] if limit is not None else out


def trove_get_by_id(sid: str, source: str | None = None) -> dict | None:
    try:
        _trove_backfill_from_jsonl()
        conn = _trove_db_conn()
        try:
            if source in TROVE_SOURCES:
                row = conn.execute(
                    "SELECT payload_json FROM scans WHERE id = ? AND source = ?", (sid, source)
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT payload_json FROM scans WHERE id = ? ORDER BY stored_at DESC LIMIT 1", (sid,)
                ).fetchone()
        finally:
            conn.close()
        if row:
            return _trove_enrich(json.loads(row[0]))
    except Exception:
        pass
    for src in (("harness", "demo") if source not in TROVE_SOURCES else (source,)):
        for rec in trove_load(src):
            if rec.get("id") == sid:
                return rec
    return None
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

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

def _bind_host() -> str:
    """Host the server binds to, from HOST or --host argv (uvicorn CLI).

    Render launches via uvicorn --host 0.0.0.0 without setting HOST,
    so argv must be consulted too; otherwise a network bind looks loopback.
    """
    host = (os.environ.get("HOST") or "").strip()
    if host:
        return host
    argv = sys.argv
    for i, arg in enumerate(argv):
        if arg == "--host" and i + 1 < len(argv):
            return argv[i + 1].strip()
        if arg.startswith("--host="):
            return arg.split("=", 1)[1].strip()
    return "127.0.0.1"

def _is_loopback_only() -> bool:
    # Unset HOST alone is NOT loopback proof: only an explicit loopback
    # bind (env or uvicorn --host) counts. Fail closed otherwise.
    return _bind_host() in LOOPBACK_HOSTS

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

def _open_paths_from_gates_db(gates_db) -> list:
    """S10: per-path open findings from Cog 4's gates.db (read-only).

    Returns [{class_id, sink, file, line, status}] for OPEN candidate paths so
    the trove diff compares paths, not just counts. Best-effort: any failure
    (no db, no table) yields [] — counts in the summary remain the record.
    """
    try:
        p = Path(gates_db)
        if not p.is_file():
            return []
        conn = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT class_id, sink_node, canonical_file, line, status "
                "FROM candidate_paths WHERE status = 'OPEN' ORDER BY class_id, canonical_file, line"
            ).fetchall()
        finally:
            conn.close()
        return [{"class_id": r[0], "sink": r[1], "file": r[2], "line": r[3], "status": r[4]} for r in rows]
    except Exception:
        return []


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
                    scan["run_receipt_summary"] = {"launcher": _r.get("launcher"), "degraded": _r.get("degraded"), "degraded_reasons": _r.get("degraded_reasons"), "degraded_label": _r.get("degraded_label"), "status": _r.get("status"), "stages": _r.get("stages")}
                    scan["summary"]["degraded_reasons"] = _r.get("degraded_reasons") or scan["summary"].get("degraded_reasons")
                    scan["summary"]["degraded_label"] = _r.get("degraded_label") or scan["summary"].get("degraded_label")
                    scan["summary"]["degraded"] = _r.get("degraded")
                except Exception:
                    scan["run_receipt_summary"] = None
            # S7: receipt verification is a real stage_chain recomputation,
            # NOT the cog-local receipt_chain ok flag (cog-local != run).
            scan["run_receipt_status"] = receipt_status_for(out_dir)
            _rs = scan["run_receipt_status"]
            if isinstance(scan.get("run_receipt_summary"), dict):
                scan["run_receipt_summary"]["receipt_status"] = _rs
            cog_local_ok = (summary.get("receipt_chain") or {}).get("ok")
            scan["summary"]["receipt_chain_cog_local"] = (
                {"ok": cog_local_ok, "scope": "cog-local (cog4/cog5), not run verification"}
                if cog_local_ok is not None else None)
            if rc == 0 and _rs.get("verified"): status = "completed"
            elif rc == 0: status = "completed_partial"
            counts = summary.get("counts") or {}
            findings.append({"severity": "info", "title": f"Pipeline finished — run_receipt: {_rs.get('status')} (verified={_rs.get('verified')}, cog-local chain ok={cog_local_ok})", "source": "pipeline_summary.json"})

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
            # S10: per-path detail from gates.db (artifacts.cog4_db, else cog4/gates.db).
            _cog4_db = (summary.get("artifacts") or {}).get("cog4_db") or str(out_dir / "cog4" / "gates.db")
            _cdb = Path(_cog4_db)
            if not _cdb.is_absolute():
                _cdb = REPO / _cdb
            scan["findings_paths"] = _open_paths_from_gates_db(_cdb)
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
    scan.update(status="completed", findings=0, findings_list=[], findings_paths=[], run_receipt=None, source="demo", run_receipt_summary={"demo": True, "note": "demo mode emits no canonical receipt"})
    trove_store(scan)
    await broadcast({"type": "done", "scan_id": scan["id"], "status": "completed", "findings": []})

@app.get("/health")
def health(): return {"status": "ok", "mode": SCAN_MODE, "source": SCAN_MODE if SCAN_MODE in TROVE_SOURCES else "harness", "auth": "required" if auth_required() else "loopback-open", "scans": len(scans)}

@app.post("/api/scans")
async def create_scan(body: ScanIn, x_token: str = Header("")):
    require_auth(x_token)
    sid = "EG-" + uuid.uuid4().hex[:6].upper()
    scan = {"id": sid, "target": body.target, "target_type": body.target_type, "mode": body.mode,
            "source": SCAN_MODE if SCAN_MODE in TROVE_SOURCES else "harness",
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
def trove_list(source: str = "harness", limit: int | None = None, x_token: str = Header("")):
    # S10: demo scans never appear in the default (harness) history listing.
    require_auth(x_token)
    return trove_load(source, max(1, min(limit, 500)) if limit is not None else None)

@app.get("/api/trove/{sid}")
def trove_get(sid: str, source: str | None = None, x_token: str = Header("")):
    require_auth(x_token)
    rec = trove_get_by_id(sid, source)
    if rec is None:
        raise HTTPException(404, "scan not in trove")
    return rec

@app.get("/api/trove/{sid}/diff/{other}")
def trove_diff(sid: str, other: str, x_token: str = Header("")):
    require_auth(x_token)
    ra, rb = trove_get_by_id(sid), trove_get_by_id(other)
    if ra is None or rb is None:
        raise HTTPException(404, "one or both scans not in trove")
    recs = {sid: ra, other: rb}
    def counts(r):
        return (r.get("summary") or {}).get("counts") or {}
    def titles(r):
        return {str(f.get("title","")) for f in (r.get("findings_list") or []) if f.get("severity")!="info"}
    a, b = recs[sid], recs[other]
    ca, cb = counts(a), counts(b)
    keys = sorted(set(ca) | set(cb))
    delta = {k: {"a": ca.get(k), "b": cb.get(k), "delta": (cb.get(k) or 0) - (ca.get(k) or 0)} for k in keys if isinstance(ca.get(k), int) or isinstance(cb.get(k), int)}
    def path_keys(r):
        return {"%s|%s|%s:%s" % (p.get("class_id"), p.get("sink"), p.get("file"), p.get("line"))
                for p in (r.get("findings_paths") or []) if isinstance(p, dict)}
    pa, pb = path_keys(a), path_keys(b)
    return {"older": sid, "newer": other,
            "slug_a": (a.get("summary") or {}).get("plugin_slug"), "slug_b": (b.get("summary") or {}).get("plugin_slug"),
            "counts_delta": delta,
            "new_findings": sorted(titles(b) - titles(a)),
            "fixed_findings": sorted(titles(a) - titles(b)),
            "shared_findings": sorted(titles(a) & titles(b)),
            # S10: when per-path rows exist, the path diff is the truthful one.
            "new_paths": sorted(pb - pa), "fixed_paths": sorted(pa - pb), "shared_paths": sorted(pa & pb)}

@app.get("/api/trove/{sid}/artifacts/{name:path}")
def trove_artifact(sid: str, name: str, x_token: str = Header("")):
    require_auth(x_token)
    rec = trove_get_by_id(sid)
    if rec is not None:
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
        # Prefer header auth; query-string tokens leak into access logs.
        # ?token= is still accepted for browser WebSocket clients (which
        # cannot set headers) but is never logged by this handler.
        presented = ws_.headers.get("x-token", "") or ws_.query_params.get("token", "")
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
    uvicorn.run(app, host=_bind_host(), port=port)