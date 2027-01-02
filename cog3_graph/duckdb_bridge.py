"""Unified SQLite health + DuckDB bridge for the whole EchoGraph project.

SQLite is the per-cog system of record (cog3 code_graph.db, cog4 gates.db,
cog5 agent.db, cog6 workflow.db, the harness control DB, and the EchoSpider
WordPress lab .ht.sqlite). DuckDB is the analytical layer on top.

This module is the single supported way to connect them:

* discover_stores()  - find every SQLite store under a results root (+ lab)
* health_check()     - integrity_check + table/row inventory, never raises
* build_central()    - materialize unified bridge tables inside the central
  DuckDB file (duckdb/echo_graph.duckdb) from every cog store. Password
  hashes from the WP lab are deliberately never copied.
* open_attached()    - open the central DB with every SQLite source ATTACHed
  read-only, so ad-hoc cross-store SQL works in one connection.
* prove_cross_store()- the join the pipeline actually needs: OPEN cog4
  candidates joined to cog3 entry points on hook name, plus lab users.

Single-writer rule is preserved: SQLite sources are only ever opened
read-only here; the central DuckDB file is written only by this bridge
(or the MergeDaemon for its own local-first schema, which is untouched).
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DUCKDB = REPO_ROOT / "duckdb" / "echo_graph.duckdb"
# Item 10: the local EchoSpider lab tree is gitignored and deletable;
# point WP_AUDIT_ECHOSPIDER_LAB at it when present, else default path.
_LAB_ROOT = Path(__import__("os").environ.get("WP_AUDIT_ECHOSPIDER_LAB") or REPO_ROOT / "echospider_lab")
DEFAULT_LAB_DB = (
    _LAB_ROOT / "wordpress" / "wp-content" / "database" / ".ht.sqlite"
)

STORE_KINDS = {
    "code_graph.db": "cog3",
    "gates.db": "cog4",
    "agent.db": "cog5",
    "workflow.db": "cog6",
    "control.sqlite3": "control",
    "registry.db": "registry",
    "ast_cache.sqlite3": "ast_cache",
    "graph.sqlite3": "graph_shard",
    ".ht.sqlite": "wp_lab",
}

def _slugify(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_]+", "_", text).strip("_").lower()
    return slug or "unknown"

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _connect_ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)

def discover_stores(results_root, lab_db=DEFAULT_LAB_DB):
    root = Path(results_root)
    found = []
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if any(part.startswith("_cog6_backup") for part in path.relative_to(root).parts):
                continue  # dedupe-rerun backups are not live stores
            if path.suffix.lower() not in {".db", ".sqlite3", ".sqlite"}:
                continue
            kind = STORE_KINDS.get(path.name, "other")
            parts = path.relative_to(root).parts
            flavor = parts[0] if len(parts) >= 3 else None
            slug = parts[1] if len(parts) >= 3 else None
            found.append({"kind": kind, "path": str(path),
                          "flavor": flavor, "plugin_slug": slug})
    if lab_db is not None:
        lab = Path(lab_db)
        if lab.is_file():
            found.append({"kind": "wp_lab", "path": str(lab),
                          "flavor": None, "plugin_slug": "__lab__"})
    return found

def health_check(path):
    p = Path(path)
    report = {"path": str(p), "exists": p.is_file(),
              "size_bytes": p.stat().st_size if p.is_file() else 0,
              "ok": False, "integrity": None, "tables": {}}
    if not p.is_file():
        report["error"] = "missing"
        return report
    try:
        con = _connect_ro(p)
        try:
            report["integrity"] = con.execute("PRAGMA integrity_check").fetchone()[0]
            report["journal_mode"] = con.execute("PRAGMA journal_mode").fetchone()[0]
            names = [r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            for name in names:
                try:
                    report["tables"][name] = con.execute(
                        'SELECT COUNT(*) FROM "' + name + '"').fetchone()[0]
                except sqlite3.Error as exc:
                    report["tables"][name] = f"error: {exc}"
            report["ok"] = report["integrity"] == "ok"
        finally:
            con.close()
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
    return report

def health_report(results_root, lab_db=DEFAULT_LAB_DB):
    stores = discover_stores(results_root, lab_db)
    results = [{**s, **health_check(s["path"])} for s in stores]
    by_kind = {}
    for r in results:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    return {
        "checked_at": _now(),
        "total": len(results),
        "ok": sum(1 for r in results if r["ok"]),
        "by_kind": by_kind,
        "stores": results,
    }

BRIDGE_SCHEMA = """
CREATE SCHEMA IF NOT EXISTS bridge;
CREATE TABLE IF NOT EXISTS bridge.sources (
    source_id VARCHAR PRIMARY KEY, kind VARCHAR, flavor VARCHAR,
    plugin_slug VARCHAR, path VARCHAR, size_bytes BIGINT, integrity VARCHAR,
    tables_json JSON, checked_at TIMESTAMP);
CREATE TABLE IF NOT EXISTS bridge.entry_points (
    flavor VARCHAR, plugin_slug VARCHAR, source_path VARCHAR,
    hook_type VARCHAR, hook_name VARCHAR, auth_context VARCHAR,
    permission_callback VARCHAR);
CREATE TABLE IF NOT EXISTS bridge.candidates (
    flavor VARCHAR, plugin_slug VARCHAR, source_path VARCHAR, source_cog VARCHAR,
    candidate_id VARCHAR, vuln_class VARCHAR, canonical_file VARCHAR,
    line BIGINT, sink_node VARCHAR, hook VARCHAR, status VARCHAR);
CREATE TABLE IF NOT EXISTS bridge.findings (
    flavor VARCHAR, plugin_slug VARCHAR, source_path VARCHAR,
    finding_id VARCHAR, state VARCHAR, dedupe_verdict VARCHAR);
CREATE TABLE IF NOT EXISTS bridge.lab_users (
    user_id BIGINT, user_login VARCHAR, user_email VARCHAR, roles VARCHAR);
CREATE TABLE IF NOT EXISTS bridge.lab_options (
    option_name VARCHAR, option_value VARCHAR);
"""

def _duckdb():
    import duckdb
    return duckdb

def open_central(duckdb_path=DEFAULT_DUCKDB, *, read_only=False):
    duckdb = _duckdb()
    p = Path(duckdb_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(p), read_only=read_only)
    try:
        con.execute("LOAD sqlite")
    except Exception:
        pass
    return con

def attach_sqlite_ro(con, alias, path):
    literal = str(Path(path)).replace("'", "''")
    for opts in ("TYPE sqlite, READ_ONLY true", "TYPE sqlite"):
        try:
            con.execute("ATTACH '" + literal + "' AS \"" + alias + "\" (" + opts + ")")
            return True
        except Exception:
            continue
    return False

@contextmanager
def open_attached(duckdb_path=DEFAULT_DUCKDB, sources=None):
    con = open_central(duckdb_path, read_only=True)
    attached = []
    try:
        for src in (sources or []):
            alias = _slugify(f"{src['kind']}__{src.get('plugin_slug') or 'root'}")
            if alias in attached:
                alias = f"{alias}__{len(attached)}"
            if attach_sqlite_ro(con, alias, src["path"]):
                attached.append(alias)
        yield con, attached
    finally:
        for alias in attached:
            try:
                con.execute('DETACH "' + alias + '"')
            except Exception:
                pass
        con.close()

def _rows(con, table, columns):
    existing = {r[1] for r in con.execute('PRAGMA table_info("' + table + '")')}
    if not existing:
        return []
    expr = ", ".join('"' + c + '"' if c in existing else "NULL" for c in columns)
    return con.execute(f'SELECT {expr} FROM "{table}"').fetchall()

def _insert(con, sql, rows):
    if not rows:
        return 0
    con.executemany(sql, rows)
    return len(rows)

def build_central(results_root, duckdb_path=DEFAULT_DUCKDB, lab_db=DEFAULT_LAB_DB):
    report = health_report(results_root, lab_db)
    con = open_central(duckdb_path)
    counts = {}
    try:
        con.execute(BRIDGE_SCHEMA)
        con.execute("BEGIN TRANSACTION")
        try:
            for t in ("sources", "entry_points", "candidates", "findings",
                      "lab_users", "lab_options"):
                con.execute(f"DELETE FROM bridge.{t}")
            sources, entry_points, candidates, findings = [], [], [], []
            checked = _now()
            _seen_sid: set[str] = set()
            for store in report["stores"]:
                sid = _slugify(f"{store['kind']}__{store.get('plugin_slug') or 'root'}__{store['flavor'] or ''}__{Path(store['path']).parent.name}")
                if sid in _seen_sid:
                    import hashlib as _hashlib
                    sid = sid + "__" + _hashlib.sha256(store["path"].encode()).hexdigest()[:8]
                _seen_sid.add(sid)
                sources.append((sid, store["kind"], store.get("flavor"),
                                store.get("plugin_slug"), store["path"],
                                store["size_bytes"], store.get("integrity"),
                                json.dumps(store["tables"]), checked))
                if not store["ok"]:
                    continue
                try:
                    scon = _connect_ro(Path(store["path"]))
                except Exception:
                    continue
                try:
                    base = (store.get("flavor"), store.get("plugin_slug"), store["path"])
                    if store["kind"] == "cog3":
                        for r in _rows(scon, "entry_points",
                                       ["hook_type", "hook_name", "auth_context", "permission_callback"]):
                            entry_points.append(base + tuple(r))
                    elif store["kind"] in ("cog4", "cog5"):
                        for r in _rows(scon, "candidate_paths",
                                       ["id", "class_id", "canonical_file", "line",
                                        "sink_node", "hook", "status"]):
                            candidates.append(base + (store["kind"],) + tuple(r))
                    elif store["kind"] == "cog6":
                        for r in _rows(scon, "findings",
                                       ["finding_id", "state", "dedupe_verdict"]):
                            findings.append(base + tuple(r))
                finally:
                    scon.close()
            counts["sources"] = _insert(con,
                "INSERT INTO bridge.sources VALUES (?,?,?,?,?,?,?,?,?)", sources)
            counts["entry_points"] = _insert(con,
                "INSERT INTO bridge.entry_points VALUES (?,?,?,?,?,?,?)", entry_points)
            counts["candidates"] = _insert(con,
                "INSERT INTO bridge.candidates VALUES (?,?,?,?,?,?,?,?,?,?,?)", candidates)
            counts["findings"] = _insert(con,
                "INSERT INTO bridge.findings VALUES (?,?,?,?,?,?)", findings)
            lab_users, lab_options = [], []
            if lab_db is not None and Path(lab_db).is_file():
                try:
                    lcon = _connect_ro(Path(lab_db))
                    try:
                        caps = {}
                        for uid, key, val in _rows(lcon, "wp_usermeta",
                                                   ["user_id", "meta_key", "meta_value"]):
                            if key and key.endswith("capabilities"):
                                caps[uid] = val
                        for uid, login, email in _rows(lcon, "wp_users",
                                                       ["ID", "user_login", "user_email"]):
                            lab_users.append((uid, login, email, caps.get(uid)))
                        for name, val in _rows(lcon, "wp_options",
                                               ["option_name", "option_value"]):
                            if name in ("siteurl", "home", "active_plugins", "blogname"):
                                lab_options.append((name, val))
                    finally:
                        lcon.close()
                except Exception:
                    pass
            counts["lab_users"] = _insert(con,
                "INSERT INTO bridge.lab_users VALUES (?,?,?,?)", lab_users)
            counts["lab_options"] = _insert(con,
                "INSERT INTO bridge.lab_options VALUES (?,?)", lab_options)
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
        con.execute("""
            CREATE OR REPLACE VIEW bridge.open_candidates_with_entrypoints AS
            SELECT c.flavor, c.plugin_slug, c.candidate_id, c.vuln_class,
                   c.canonical_file, c.line, c.status,
                   e.hook_type, e.hook_name, e.auth_context, e.permission_callback
            FROM bridge.candidates c
            JOIN bridge.entry_points e
              ON e.plugin_slug = c.plugin_slug AND e.hook_name = c.hook
            WHERE c.status = 'OPEN'""")
    finally:
        con.close()
    manifest = {"built_at": _now(), "duckdb": str(duckdb_path),
                "health": {"total": report["total"], "ok": report["ok"],
                           "by_kind": report["by_kind"]},
                "bridge_rows": counts}
    manifest_path = Path(duckdb_path).parent / "bridge_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return {**manifest, "manifest_path": str(manifest_path)}

def prove_cross_store(duckdb_path=DEFAULT_DUCKDB):
    con = open_central(duckdb_path, read_only=True)
    try:
        def one(sql):
            return con.execute(sql).fetchone()[0]
        return {
            "open_candidates": one("SELECT COUNT(*) FROM bridge.candidates WHERE status='OPEN'"),
            "open_candidates_with_entrypoint": one(
                "SELECT COUNT(*) FROM bridge.open_candidates_with_entrypoints"),
            "entry_points": one("SELECT COUNT(*) FROM bridge.entry_points"),
            "findings": one("SELECT COUNT(*) FROM bridge.findings"),
            "lab_users": one("SELECT COUNT(*) FROM bridge.lab_users"),
            "plugins_with_open_candidates": one(
                "SELECT COUNT(DISTINCT plugin_slug) FROM bridge.candidates WHERE status='OPEN'"),
        }
    finally:
        con.close()

def main(argv=None):
    ap = argparse.ArgumentParser(prog="duckdb_bridge")
    ap.add_argument("--results-root", required=True)
    ap.add_argument("--duckdb", default=str(DEFAULT_DUCKDB))
    ap.add_argument("--lab-db", default=str(DEFAULT_LAB_DB))
    ap.add_argument("--health-only", action="store_true")
    ap.add_argument("--prove", action="store_true")
    args = ap.parse_args(argv)
    if args.health_only:
        report = health_report(args.results_root, args.lab_db)
        print(json.dumps({"total": report["total"], "ok": report["ok"],
                          "by_kind": report["by_kind"]}, indent=2))
        return 0
    result = build_central(args.results_root, args.duckdb, args.lab_db)
    print(json.dumps(result, indent=2, default=str))
    if args.prove:
        print("cross-store proof:", json.dumps(prove_cross_store(args.duckdb)))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())