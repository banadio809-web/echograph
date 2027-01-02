"""Bundled WordPress DB snapshot/restore + per-attempt reset provider (gap 8).

Satisfies two contracts:
- sandbox.StateSnapshotAdapter receipt: snapshot_state()->{snapshot_id,state_hash},
  restore_state(snap)->{restored,snapshot_id,state_hash} verified by readback hash.
- state.run_state_differential triple: snapshot/restore/observe callables.
- EchoSpider per-attempt reset: reset_provider() with before/after_attempt().

Backends are injectable; no hard dependency on wp-cli/docker/sqlite-server.
Fail-closed: unavailable/missing tool raises SnapshotUnavailable, never fake-ready.
"""
from __future__ import annotations
import copy
import hashlib
import json
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from .sandbox import canonical_state_hash
try:
    from .safety import SafetyGovernor
except Exception:  # pragma: no cover
    SafetyGovernor = None  # type: ignore

class SnapshotUnavailable(RuntimeError):
    pass

def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()

def _lookup(state: Any, key: str):
    if not isinstance(state, dict):
        return None
    if key in state:
        return copy.deepcopy(state[key])
    # nested "option:foo" style: try split on type prefix
    if ":" in key:
        head, rest = key.split(":", 1)
        node = state.get(head)
        if isinstance(node, dict) and rest in node:
            return copy.deepcopy(node[rest])
        # flat store keyed by rest
        if rest in state:
            return copy.deepcopy(state[rest])
    return None

def _default_runner(argv, cwd=None):
    try:
        r = subprocess.run(list(argv), capture_output=True, text=True, timeout=120, cwd=str(cwd) if cwd else None)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError as e:
        return 127, str(e)
    except Exception as e:
        return 1, f"{type(e).__name__}: {e}"

class SQLiteStateBackend:
    """Stores current state JSON + snapshots in a SQLite table (tests/local)."""
    name = "sqlite"
    def __init__(self, db_path, initial_state=None, read_state=None, write_state=None):
        self.db_path = Path(db_path)
        self._read = read_state
        self._write = write_state
        self._init_db()
        if initial_state is not None and self._read is None:
            self.set_current(initial_state)
        elif self._read is None and self._raw_current() is None:
            self.set_current({})
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(self.db_path))
        c.row_factory = sqlite3.Row
        return c
    def _init_db(self):
        c = self._conn()
        try:
            c.execute("CREATE TABLE IF NOT EXISTS eg_snapshots(snapshot_id TEXT PRIMARY KEY,state_hash TEXT NOT NULL,state_json TEXT NOT NULL)")
            c.execute("CREATE TABLE IF NOT EXISTS eg_current(id INTEGER PRIMARY KEY,state_json TEXT NOT NULL)")
            c.commit()
        finally:
            c.close()
    # current state plumbing
    def _raw_current(self):
        c=self._conn()
        try:
            r=c.execute("SELECT state_json FROM eg_current WHERE id=1").fetchone()
            return json.loads(r[0]) if r else None
        finally:
            c.close()
    def set_current(self, state):
        c=self._conn()
        try:
            c.execute("INSERT INTO eg_current(id,state_json) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET state_json=excluded.state_json",(json.dumps(state,sort_keys=True),))
            c.commit()
        finally:
            c.close()
    def read_state(self):
        if self._read:
            return copy.deepcopy(self._read())
        s=self._raw_current()
        return copy.deepcopy(s) if isinstance(s,dict) else {}
    def write_state(self, state):
        if self._write:
            self._write(copy.deepcopy(state))
        else:
            self.set_current(state)
    def doctor(self):
        try:
            c=self._conn()
            c.execute("SELECT 1")
            c.close()
            return {"available": True, "backend": self.name, "db_path": str(self.db_path), "reason": None}
        except Exception as e:
            return {"available": False, "backend": self.name, "db_path": str(self.db_path), "reason": f"{type(e).__name__}: {e}"}
    def capture(self):
        state=self.read_state()
        if not isinstance(state,dict):
            raise SnapshotUnavailable("state provider must return an object")
        h=canonical_state_hash(state)
        sid="snap_"+h.split(":",1)[1][:16]
        # disambiguate repeated identical snapshots stored later under same id is fine (content-addressed)
        c=self._conn()
        try:
            c.execute("INSERT OR REPLACE INTO eg_snapshots VALUES(?,?,?)",(sid,h,json.dumps(state,sort_keys=True)))
            c.commit()
        finally:
            c.close()
        return {"snapshot_id": sid, "state_hash": h, "state": copy.deepcopy(state)}
    def load(self, snapshot_id):
        c=self._conn()
        try:
            r=c.execute("SELECT state_hash,state_json FROM eg_snapshots WHERE snapshot_id=?",(snapshot_id,)).fetchone()
        finally:
            c.close()
        if not r:
            raise SnapshotUnavailable(f"unknown snapshot: {snapshot_id}")
        return r[0], json.loads(r[1])
    def restore(self, snapshot):
        sid=str(snapshot.get("snapshot_id") or "")
        exp=str(snapshot.get("state_hash") or "")
        stored_hash, state = self.load(sid)
        if exp and stored_hash != exp:
            return {"restored": False, "snapshot_id": sid, "state_hash": stored_hash}
        self.write_state(state)
        observed=self.read_state()
        oh=canonical_state_hash(observed) if isinstance(observed,dict) else "sha256:invalid"
        return {"restored": oh==exp, "snapshot_id": sid, "state_hash": oh}
    def observe_state(self, key):
        return {key: _lookup(self.read_state(), key)}

class FileStateBackend(SQLiteStateBackend):
    """JSON file/directory backend; snapshots dir + current.json (no sqlite server)."""
    name="file"
    def __init__(self, path, initial_state=None, read_state=None, write_state=None):
        # Delegate storage semantics to a sqlite file inside the supplied path is surprising;
        # instead reuse SQLite machinery with db at path/state.sqlite3 if path is dir-like,
        # but expose file-style doctor. Simpler: treat path as directory.
        self.root = Path(path)
        self.root.mkdir(parents=True, exist_ok=True)
        super().__init__(self.root/"state.sqlite3", initial_state=initial_state, read_state=read_state, write_state=write_state)
    def doctor(self):
        d=super().doctor()
        d["backend"]="file"
        d["path"]=str(self.root)
        return d

class WPCLIDumpBackend:
    """wp db export/import backend. Runner injectable: callable(argv,cwd)->(rc,out)."""
    name="wpcli"
    def __init__(self, runner=None, cwd=None, work_dir=None):
        self.runner = runner or _default_runner
        self.cwd = str(cwd) if cwd else None
        self.work_dir = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="eg-wpcli-"))
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._manifest_path = self.work_dir/"snapshots.json"
        self._manifest={}
        if self._manifest_path.is_file():
            try:
                self._manifest=json.loads(self._manifest_path.read_text(encoding="utf-8"))
            except Exception:
                self._manifest={}
    def _run(self, argv):
        rc,out = self.runner(list(argv), self.cwd)
        return int(rc), str(out or "")
    def doctor(self):
        if shutil.which("wp") is None and self.runner is _default_runner:
            # still probe via runner for injectable fakes; default runner will rc127
            pass
        try:
            rc,out=self._run(["wp","--version"])
        except Exception as e:
            return {"available": False,"backend":self.name,"reason":f"wp-cli unavailable: {type(e).__name__}: {e}"}
        if rc!=0:
            return {"available": False,"backend":self.name,"reason":f"wp-cli unavailable (rc={rc}): {out.strip()[:200]}"}
        return {"available": True,"backend":self.name,"reason":None,"version":out.strip().splitlines()[0] if out.strip() else None}
    def _require(self):
        d=self.doctor()
        if not d["available"]:
            raise SnapshotUnavailable(d["reason"] or "wp-cli unavailable")
        return d
    def _export(self, dest: Path):
        rc,out=self._run(["wp","db","export",str(dest)])
        if rc!=0:
            raise SnapshotUnavailable(f"wp db export failed rc={rc}: {out.strip()[:300]}")
        if not dest.is_file():
            raise SnapshotUnavailable("wp db export produced no file")
        return dest
    def capture(self):
        self._require()
        tmp=self.work_dir/"export_tmp.sql"
        self._export(tmp)
        digest=_file_sha256(tmp)
        sid="snap_"+digest.split(":",1)[1][:16]
        dest=self.work_dir/f"{sid}.sql"
        if dest.resolve()!=tmp.resolve():
            shutil.copyfile(tmp,dest)
        self._manifest[sid]={"state_hash":digest,"file":str(dest)}
        self._manifest_path.write_text(json.dumps(self._manifest,indent=2,sort_keys=True),encoding="utf-8")
        return {"snapshot_id":sid,"state_hash":digest,"state":{"db_hash":digest}}
    def restore(self, snapshot):
        sid=str(snapshot.get("snapshot_id") or "")
        exp=str(snapshot.get("state_hash") or "")
        self._require()
        info=self._manifest.get(sid)
        if not info:
            raise SnapshotUnavailable(f"unknown snapshot: {sid}")
        src=Path(info["file"])
        if not src.is_file():
            raise SnapshotUnavailable(f"snapshot file missing: {src}")
        rc,out=self._run(["wp","db","import",str(src)])
        if rc!=0:
            raise SnapshotUnavailable(f"wp db import failed rc={rc}: {out.strip()[:300]}")
        # verify by re-export hash
        tmp=self.work_dir/"verify_tmp.sql"
        self._export(tmp)
        oh=_file_sha256(tmp)
        return {"restored": oh==exp, "snapshot_id": sid, "state_hash": oh}
    def read_state(self):
        self._require()
        tmp=self.work_dir/"read_tmp.sql"
        self._export(tmp)
        return {"db_hash":_file_sha256(tmp)}
    def observe_state(self, key):
        return {key: _lookup(self.read_state(), key)}
    def doctor_cached(self): return self.doctor()

class PerAttemptResetProvider:
    """EchoSpider/state per-attempt reset: baseline captured once, restored verified each attempt."""
    def __init__(self, provider):
        self.provider=provider
        self._baseline=None
        self.attempts=0
    def _ensure(self):
        if self._baseline is None:
            self._baseline=self.provider.snapshot_state()
        return self._baseline
    def before_attempt(self):
        snap=self._ensure()
        receipt=self.provider.restore_state(snap)
        self.attempts+=1
        receipt=dict(receipt)
        receipt.setdefault("phase","before_attempt")
        return receipt
    def after_attempt(self):
        snap=self._ensure()
        receipt=self.provider.restore_state(snap)
        receipt=dict(receipt)
        receipt.setdefault("phase","after_attempt")
        return receipt
    def probe(self):
        return self.before_attempt()
    # aliases some callers may expect
    reset = before_attempt

class WordPressDBSnapshotProvider:
    def __init__(self, backend=None, sandbox_url=None, read_state=None, write_state=None, reader=None, **kw):
        if backend is None:
            raise SnapshotUnavailable("no state backend supplied")
        self.backend=backend
        self.sandbox_url=sandbox_url
        if sandbox_url and SafetyGovernor is not None:
            try:
                SafetyGovernor().check_target(sandbox_url)
            except Exception:
                raise
        # wire explicit read/write into sqlite/file backends lacking them
        if isinstance(backend, SQLiteStateBackend):
            if read_state is not None and backend._read is None:
                backend._read=read_state
            if write_state is not None and backend._write is None:
                backend._write=write_state
            if read_state is not None:
                self._extra_read=read_state
            if write_state is not None:
                self._extra_write=write_state
        self.reader=reader
        self._read_override=read_state
        self._write_override=write_state
    def doctor(self):
        try:
            d=self.backend.doctor()
        except Exception as e:
            return {"available":False,"backend":getattr(self.backend,"name","unknown"),"reason":f"{type(e).__name__}: {e}"}
        if not isinstance(d,dict):
            return {"available":False,"reason":"doctor must return object"}
        d=dict(d)
        d.setdefault("available", False)
        return d
    def _require(self):
        d=self.doctor()
        if not d.get("available"):
            raise SnapshotUnavailable(d.get("reason") or "state backend unavailable")
        return d
    def snapshot_state(self):
        self._require()
        info=self.backend.capture()
        if not isinstance(info,dict) or not info.get("snapshot_id") or not info.get("state_hash"):
            raise SnapshotUnavailable("backend capture must return snapshot_id and state_hash")
        return {"snapshot_id": info["snapshot_id"], "state_hash": info["state_hash"]}
    def restore_state(self, snapshot):
        self._require()
        if not isinstance(snapshot,dict) or not snapshot.get("snapshot_id") or not snapshot.get("state_hash"):
            raise ValueError("restore requires a bound snapshot id and hash")
        # Explicit write/read overrides (adapter semantics) for non-db backends:
        r=self.backend.restore(snapshot)
        if not isinstance(r,dict):
            raise SnapshotUnavailable("backend restore must return a receipt")
        return {"restored": bool(r.get("restored") is True), "snapshot_id": r.get("snapshot_id",snapshot["snapshot_id"]), "state_hash": r.get("state_hash")}
    def observe_state(self, key):
        if self.reader is not None:
            v=self.reader(key)
            if isinstance(v,dict) and key in v:
                return {key: v[key]}
            if isinstance(v,dict):
                return {key: v.get(key)}
            return {key: v}
        if hasattr(self.backend,"observe_state"):
            # for sqlite with external read override, backend already wired
            return self.backend.observe_state(key)
        return {key: _lookup(self.backend.read_state(), key)}
    # aliases
    snapshot=snapshot_state
    restore=restore_state
    observe=observe_state
    def reset_provider(self): return PerAttemptResetProvider(self)
    def probe_round_trip(self):
        snap=self.snapshot_state()
        receipt=self.restore_state(snap)
        verified=bool(receipt.get("restored") is True and receipt.get("snapshot_id")==snap["snapshot_id"] and receipt.get("state_hash")==snap["state_hash"])
        return {"verified":verified,"snapshot":snap,"receipt":receipt}

def provider_ready(provider) -> dict:
    if provider is None:
        return {"ready":False,"reason":"no state provider supplied (missing backend)"}
    if isinstance(provider, WordPressDBSnapshotProvider):
        d=provider.doctor()
        return {"ready":bool(d.get("available")),"reason":d.get("reason") or ("backend available" if d.get("available") else "backend unavailable"),"doctor":d}
    if hasattr(provider,"doctor"):
        try:
            d=provider.doctor()
        except Exception as e:
            return {"ready":False,"reason":f"{type(e).__name__}: {e}"}
        if isinstance(d,dict):
            return {"ready":bool(d.get("available")),"reason":d.get("reason") or ("backend available" if d.get("available") else "backend unavailable"),"doctor":d}
    if callable(getattr(provider,"snapshot_state",None)) and callable(getattr(provider,"restore_state",None)):
        return {"ready":True,"reason":"provider exposes snapshot/restore callbacks","doctor":{"available":True}}
    return {"ready":False,"reason":"provider does not expose snapshot/restore or doctor()"}

def make_wp_state_provider(backend=None, sandbox_url=None, db_path=None, runner=None, cwd=None, work_dir=None, read_state=None, write_state=None, reader=None, initial_state=None, **kw):
    """Factory -> provider. backend may be instance, name str, or None (with db_path=sqlite)."""
    if backend is None:
        backend = SQLiteStateBackend(db_path or "echograph_wp_state.sqlite3", initial_state=initial_state, read_state=read_state, write_state=write_state)
    elif isinstance(backend,str):
        n=backend.lower()
        if n=="sqlite":
            backend=SQLiteStateBackend(db_path or kw.get("path") or "echograph_wp_state.sqlite3", initial_state=initial_state, read_state=read_state, write_state=write_state)
        elif n=="file":
            backend=FileStateBackend(db_path or kw.get("path") or "echograph_wp_state_dir", initial_state=initial_state, read_state=read_state, write_state=write_state)
        elif n=="wpcli":
            backend=WPCLIDumpBackend(runner=runner, cwd=cwd or kw.get("wp_path"), work_dir=work_dir)
        else:
            raise ValueError(f"unknown wp state backend: {backend}")
    elif isinstance(backend, WordPressDBSnapshotProvider):
        return backend
    return WordPressDBSnapshotProvider(backend, sandbox_url=sandbox_url, read_state=read_state, write_state=write_state, reader=reader)

def make_state_triple(provider):
    return (provider.snapshot_state, provider.restore_state, provider.observe_state)

# Convenience factory returning triple as spec'd: make_wp_state_provider(...) in some
# callers expected triple; support via make_wp_state_provider_triple.
def make_wp_state_provider_triple(backend=None, sandbox_url=None, **kw):
    p=make_wp_state_provider(backend, sandbox_url=sandbox_url, **kw)
    return make_state_triple(p)

def verify_round_trip(snapshot_fn, restore_fn) -> dict:
    try:
        snap=snapshot_fn()
    except Exception as e:
        return {"verified":False,"reason":f"probe snapshot failed: {type(e).__name__}: {e}"}
    if not isinstance(snap,dict) or not snap.get("snapshot_id") or not snap.get("state_hash"):
        return {"verified":False,"reason":"probe snapshot must bind snapshot_id and state_hash","snapshot":snap}
    try:
        receipt=restore_fn(snap)
    except Exception as e:
        return {"verified":False,"reason":f"probe restore failed: {type(e).__name__}: {e}","snapshot":snap}
    verified=bool(isinstance(receipt,dict) and receipt.get("restored") is True and receipt.get("snapshot_id")==snap["snapshot_id"] and receipt.get("state_hash")==snap["state_hash"])
    return {"verified":verified,"reason":None if verified else "probe restore receipt did not verify (restored/snapshot_id/state_hash mismatch)","snapshot":snap,"receipt":receipt}
