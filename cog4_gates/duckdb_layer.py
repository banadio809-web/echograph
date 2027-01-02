"""DuckDB analytical layer for EchoGraph (ADR-0002).

QUARANTINED (wire-or-quarantine 2026-12-29) -- see experimental/README.md. Batch analytics only; not the per-run kill path.

Provides a columnar analytics surface over findings, candidates, obligations,
and advisory feeds. Reads from SQLite control plane and graph shards via the
DuckDB ``sqlite`` extension; writes enriched findings; optionally syncs to
MotherDuck when token is present.

Feature flags:
- ``WP_AUDIT_DUCKDB=1``      — enable DuckDB layer (default off during migration)
- ``WP_AUDIT_MOTHERDUCK=1``  — enable MotherDuck cloud sync (needs MOTHERDUCK_TOKEN)
- ``WP_AUDIT_DUCKDB_PARQUET=1`` — also write Parquet exports
"""

from __future__ import annotations

import argparse
import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = "1.0.0"
FEATURE_FLAG = "duckdb_layer"
FLAG_ENV = "WP_AUDIT_DUCKDB"
MOTHERDUCK_FLAG_ENV = "WP_AUDIT_MOTHERDUCK"
PARQUET_FLAG_ENV = "WP_AUDIT_DUCKDB_PARQUET"

DEFAULT_DUCKDB_PATH = Path("duckdb/echo_graph.duckdb")
DEFAULT_CONTROL_DB = Path("var/wp-audit-harness/control/control.sqlite3")
DEFAULT_SHARDS_GLOB = "var/wp-audit-harness/shards/*/*/graph.sqlite3"

# ── Feature flags ────────────────────────────────────────────────────────

def feature_enabled() -> bool:
    return os.environ.get(FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def motherduck_enabled() -> bool:
    return os.environ.get(MOTHERDUCK_FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def parquet_enabled() -> bool:
    return os.environ.get(PARQUET_FLAG_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


# ── Schema ───────────────────────────────────────────────────────────────

DUCKDB_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    candidate_id     VARCHAR PRIMARY KEY,
    slug             VARCHAR NOT NULL,
    version          VARCHAR NOT NULL,
    artifact_sha256  VARCHAR,
    sink_function    VARCHAR,
    sink_file        VARCHAR,
    sink_line        BIGINT,
    source_expr      VARCHAR,
    taint_mask       BIGINT,
    guard_level      BIGINT,
    nonce_verified   BOOLEAN,
    privilege_tier   BIGINT,
    severity         VARCHAR,
    confidence       DOUBLE,
    scan_run_id      VARCHAR,
    created_at       TIMESTAMP
);

CREATE TABLE IF NOT EXISTS candidates (
    candidate_id     VARCHAR PRIMARY KEY,
    slug             VARCHAR NOT NULL,
    version          VARCHAR NOT NULL,
    artifact_sha256  VARCHAR,
    origin           VARCHAR,
    signal_level     VARCHAR,
    entrypoint_kind  VARCHAR,
    entrypoint_id    VARCHAR,
    sink_kind        VARCHAR,
    guard_summary    VARCHAR,
    obligations_json JSON,
    created_at       TIMESTAMP
);

CREATE TABLE IF NOT EXISTS obligations (
    obligation_id    VARCHAR PRIMARY KEY,
    candidate_id     VARCHAR,
    kind             VARCHAR,
    description      VARCHAR,
    status           VARCHAR,
    binding          VARCHAR,
    verified         BOOLEAN DEFAULT FALSE,
    receipt          VARCHAR
);

CREATE TABLE IF NOT EXISTS advisory_entries (
    advisory_id      VARCHAR,
    source           VARCHAR,
    plugin_slug      VARCHAR,
    summary          VARCHAR,
    severity         DOUBLE,
    cvss_vector      VARCHAR,
    patched_versions VARCHAR[],
    vulnerable_ranges VARCHAR[],
    cve              VARCHAR,
    aliases          VARCHAR[],
    published_at     TIMESTAMP,
    PRIMARY KEY (source, advisory_id)
);

CREATE TABLE IF NOT EXISTS audit_runs (
    run_id           VARCHAR PRIMARY KEY,
    slug             VARCHAR NOT NULL,
    version          VARCHAR NOT NULL,
    artifact_sha256  VARCHAR,
    profile          VARCHAR,
    harness_version  VARCHAR,
    ruleset_version  VARCHAR,
    status           VARCHAR,
    created_at       TIMESTAMP,
    finished_at      TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ingest_batches (
    batch_id         VARCHAR PRIMARY KEY,
    dataset          VARCHAR,
    schema_version   VARCHAR,
    row_count        BIGINT,
    checksum         VARCHAR,
    status           VARCHAR,
    created_at       TIMESTAMP
);

CREATE TABLE IF NOT EXISTS reconciliation_log (
    check_id         VARCHAR PRIMARY KEY,
    table_name       VARCHAR,
    sqlite_count     BIGINT,
    duckdb_count     BIGINT,
    match            BOOLEAN,
    checked_at       TIMESTAMP
);
"""

# ── Connection management ─────────────────────────────────────────────────

@contextmanager
def duckdb_connection(path: Path | str = DEFAULT_DUCKDB_PATH, *, read_only: bool = False):
    """Yield a DuckDB connection with required extensions loaded.

    Args:
        path: path to DuckDB file (created if not exists).
        read_only: open read-only (for queries).
    """
    import duckdb  # local import so module loads without duckdb

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(p), read_only=read_only)
    try:
        con.execute("LOAD json")
        con.execute("LOAD parquet")
        try:
            con.execute("LOAD sqlite")
        except Exception:
            pass  # sqlite ext may already be loaded or unavailable
        yield con
    finally:
        con.close()


def init_schema(con, *, if_not_exists: bool = True) -> None:
    """Create DuckDB schema (idempotent)."""
    con.execute(DUCKDB_SCHEMA)


# ── SQLite attach (read control plane + shards) ──────────────────────────

def attach_sqlite(con, sqlite_path: Path | str) -> bool:
    """ATTACH a SQLite file to the DuckDB connection via sqlite extension.

    Returns True on success.
    """
    try:
        con.execute(f"ATTACH '{sqlite_path}' AS sqlite_src (TYPE sqlite)")
        return True
    except Exception:
        return False


def list_sqlite_tables(con, schema: str = "sqlite_src") -> list[str]:
    """List tables in an attached SQLite schema."""
    try:
        rows = con.execute(
            f"SELECT table_name FROM information_schema.tables WHERE table_schema = '{schema}'"
        ).fetchall()
        return [r[0] for r in rows]
    except Exception:
        return []


def export_sqlite_table_to_duckdb(
    con,
    sqlite_path: Path | str,
    sqlite_table: str,
    duckdb_table: str,
    *,
    replace: bool = True,
) -> int:
    """Export one SQLite table to a DuckDB table.

    Returns row count inserted.
    """
    attach_sqlite(con, sqlite_path)
    # Check table exists
    try:
        con.execute(f"SELECT 1 FROM sqlite_src.{sqlite_table} LIMIT 0")
    except Exception:
        return 0

    if replace:
        con.execute(f"DROP TABLE IF EXISTS {duckdb_table}")

    # Get column names from SQLite
    cols = con.execute(f"PRAGMA sqlite_src.table_info({sqlite_table})").fetchall()
    col_names = [c[1] for c in cols]

    # Create DuckDB table with VARCHAR columns (safe default; DuckDB infers on INSERT)
    col_defs = ", ".join(f'"{c}" VARCHAR' for c in col_names)
    con.execute(f"CREATE TABLE IF NOT EXISTS {duckdb_table} ({col_defs})")

    # Insert via INSERT ... SELECT from attached sqlite
    col_list = ", ".join(f'"{c}"' for c in col_names)
    con.execute(
        f"INSERT INTO {duckdb_table} ({col_list}) "
        f"SELECT {col_list} FROM sqlite_src.{sqlite_table}"
    )
    return con.execute(f"SELECT COUNT(*) FROM {duckdb_table}").fetchone()[0]


def export_all_shards_to_duckdb(
    con,
    shards_glob: str = DEFAULT_SHARDS_GLOB,
    *,
    table_prefix: str = "shard",
) -> dict[str, int]:
    """Export all graph.sqlite3 shards into DuckDB tables (one table per shard per table).

    Returns dict mapping (shard_id, table) -> row count.
    """
    import glob as _glob
    counts: dict[str, int] = {}
    shard_files = sorted(_glob.glob(shards_glob))
    for shard_file in shard_files:
        shard_id = Path(shard_file).parent.name
        # Re-attach this shard
        con.execute(f"DETACH IF EXISTS shard_{shard_id}")
        con.execute(f"ATTACH '{shard_file}' AS shard_{shard_id} (TYPE sqlite)")
        tables = list_sqlite_tables(con, schema=f"shard_{shard_id}")
        for t in tables:
            if t.startswith("sqlite_") or t.startswith("shard_"):
                continue
            duck_table = f"{table_prefix}_{shard_id}_{t}"
            try:
                cnt = export_sqlite_table_to_duckdb(
                    con, shard_file, t, duck_table, replace=True,
                )
                counts[f"{shard_id}.{t}"] = cnt
            except Exception:
                counts[f"{shard_id}.{t}"] = -1
        con.execute(f"DETACH shard_{shard_id}")
    return counts


def duckdb_connection_connection():
    """Helper to get current con from context (placeholder for export_all_shards)."""
    # This is a hack; export_all_shards_to_duckdb uses the passed con directly
    return None


# ── Queries ──────────────────────────────────────────────────────────────

def query_findings_with_advisories(
    con,
    min_cvss: float = 0.0,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Enriched findings join: findings LEFT JOIN advisory_entries on slug/version.

    Returns rows where advisory severity >= min_cvss.
    """
    query = """
    SELECT f.candidate_id, f.slug, f.version, f.sink_function, f.severity AS finding_severity,
           a.advisory_id, a.source AS advisory_source, a.severity AS advisory_cvss,
           a.patched_versions, a.vulnerable_ranges, a.cve, a.aliases
    FROM findings f
    JOIN advisory_entries a
      ON a.plugin_slug = f.slug
    WHERE a.severity >= ?
    ORDER BY a.severity DESC
    LIMIT ?
    """
    try:
        rows = con.execute(query, [min_cvss, limit]).fetchall()
        cols = [d[0] for d in con.description]
        return [dict(zip(cols, r)) for r in rows]
    except Exception:
        return []


def query_cross_shard_findings(
    con,
    shard_prefix: str = "shard_",
) -> list[dict[str, Any]]:
    """Union findings across all attached shard schemas.

    Returns combined finding rows from all shards.
    """
    # Discover shard tables
    try:
        tables = con.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema LIKE 'shard_%' AND table_name LIKE '%finding_occurrences'"
        ).fetchall()
    except Exception:
        return []

    results = []
    for (t,) in tables:
        try:
            rows = con.execute(f"SELECT * FROM {t} LIMIT 1000").fetchall()
            cols = [d[0] for d in con.description]
            for r in rows:
                results.append(dict(zip(cols, r)))
        except Exception:
            continue
    return results


def query_obligation_summary(con) -> list[dict[str, Any]]:
    """Count obligations by status and kind."""
    try:
        rows = con.execute(
            "SELECT kind, status, COUNT(*) AS cnt FROM obligations GROUP BY kind, status ORDER BY cnt DESC"
        ).fetchall()
        return [{"kind": r[0], "status": r[1], "count": r[2]} for r in rows]
    except Exception:
        return []


def query_top_risk_plugins(con, limit: int = 20) -> list[dict[str, Any]]:
    """Plugins with most confirmed obligations."""
    try:
        rows = con.execute(
            "SELECT f.slug, f.version, COUNT(*) AS obligation_count "
            "FROM obligations o "
            "JOIN candidates c ON o.candidate_id = c.candidate_id "
            "JOIN findings f ON c.candidate_id = f.candidate_id "
            "WHERE o.verified = TRUE "
            "GROUP BY f.slug, f.version "
            "ORDER BY obligation_count DESC "
            "LIMIT ?",
            [limit],
        ).fetchall()
        return [{"slug": r[0], "version": r[1], "confirmed_count": r[2]} for r in rows]
    except Exception:
        return []


# ── Reconciliation ───────────────────────────────────────────────────────

def reconcile_sqlite_vs_duckdb(
    con,
    control_db: Path | str = DEFAULT_CONTROL_DB,
    *,
    tables: Iterable[str] = ("plugins", "artifacts", "audit_runs", "jobs"),
) -> list[dict[str, Any]]:
    """Compare row counts between SQLite control plane and DuckDB.

    Returns list of reconciliation entries. Appends to reconciliation_log.
    """
    attach_sqlite(con, control_db)
    results = []
    for t in tables:
        try:
            sqlite_count = con.execute(f"SELECT COUNT(*) FROM sqlite_src.{t}").fetchone()[0]
        except Exception:
            sqlite_count = -1
        try:
            duck_count = con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        except Exception:
            duck_count = -1
        match = (sqlite_count == duck_count)
        entry = {
            "check_id": f"{t}:{con.execute('SELECT now()').fetchone()[0]}",
            "table_name": t,
            "sqlite_count": sqlite_count,
            "duckdb_count": duck_count,
            "match": match,
        }
        results.append(entry)
        try:
            con.execute(
                "INSERT OR REPLACE INTO reconciliation_log(check_id, table_name, sqlite_count, duckdb_count, match, checked_at) "
                "VALUES (?, ?, ?, ?, ?, now())",
                [entry["check_id"], t, sqlite_count, duck_count, match],
            )
        except Exception:
            pass
    return results


# ── Parquet export ───────────────────────────────────────────────────────

def export_table_to_parquet(
    con,
    duckdb_table: str,
    output_path: Path | str,
    *,
    overwrite: bool = True,
) -> int:
    """Export a DuckDB table to Parquet. Returns row count."""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if overwrite and p.exists():
        p.unlink()
    con.execute(
        f"COPY {duckdb_table} TO '{p}' (FORMAT PARQUET, COMPRESSION ZSTD)"
    )
    return con.execute(f"SELECT COUNT(*) FROM {duckdb_table}").fetchone()[0]


def read_parquet_as_duckdb(con, parquet_path: Path | str, *, table_name: str | None = None) -> str:
    """Register a Parquet file as a DuckDB view. Returns view/table name."""
    name = table_name or Path(parquet_path).stem
    con.execute(f"CREATE OR REPLACE VIEW {name} AS SELECT * FROM read_parquet('{parquet_path}')")
    return name


# ── MotherDuck sync (optional) ───────────────────────────────────────────

def sync_to_motherduck(con, database: str = "echo_graph", *, schema: str = "main") -> bool:
    """Attempt to attach a MotherDuck database and sync local tables.

    Requires MOTHERDUCK_TOKEN env and motherduck extension loaded.
    Returns True on success.
    """
    token = os.environ.get("MOTHERDUCK_TOKEN", "")
    if not token:
        return False
    try:
        con.execute(f"ATTACH 'md:{database}' AS md (TYPE motherduck, READ_WRITE)")
        # Copy tables from main to md (simple approach: create + insert)
        tables = con.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
        ).fetchall()
        for (t,) in tables:
            if t in ("migration_versions", "duckdb_tables"):
                continue
            try:
                con.execute(f"CREATE OR REPLACE TABLE md.{schema}.{t} AS SELECT * FROM main.{t}")
            except Exception:
                pass
        con.execute("DETACH md")
        return True
    except Exception:
        return False


# ── Initialization ───────────────────────────────────────────────────────

def initialize_duckdb(
    duckdb_path: Path | str = DEFAULT_DUCKDB_PATH,
    *,
    control_db: Path | str = DEFAULT_CONTROL_DB,
    shards_glob: str = DEFAULT_SHARDS_GLOB,
    backfill: bool = True,
) -> dict[str, Any]:
    """Initialize DuckDB schema, optionally backfill from SQLite.

    Returns status dict.
    """
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "duckdb_path": str(duckdb_path),
        "backfilled_tables": {},
        "errors": [],
    }

    with duckdb_connection(duckdb_path) as con:
        init_schema(con)
        result["schema"] = "created"

        if backfill:
            # Export control plane tables
            control_tables = ["plugins", "artifacts", "audit_runs", "jobs", "blobs", "version_files"]
            for t in control_tables:
                try:
                    cnt = export_sqlite_table_to_duckdb(
                        con, control_db, t, t, replace=True,
                    )
                    result["backfilled_tables"][t] = cnt
                except Exception as e:
                    result["errors"].append(f"{t}: {e}")

            # Export graph shards
            shard_counts = export_all_shards_to_duckdb(con, shards_glob)
            result["backfilled_tables"]["shards"] = len(shard_counts)
            result["shard_counts"] = shard_counts

            # Reconcile
            recon = reconcile_sqlite_vs_duckdb(con, control_db)
            result["reconciliation"] = recon

    return result


# ── CLI ──────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duckdb-path", default=str(DEFAULT_DUCKDB_PATH))
    parser.add_argument("--control-db", default=str(DEFAULT_CONTROL_DB))
    parser.add_argument("--shards-glob", default=DEFAULT_SHARDS_GLOB)
    parser.add_argument("--init", action="store_true", help="Initialize schema + backfill")
    parser.add_argument("--reconcile", action="store_true", help="Reconcile SQLite vs DuckDB")
    parser.add_argument("--query", help="SQL query to execute")
    parser.add_argument("--export-parquet", help="Export a table to Parquet")
    parser.add_argument("--motherduck-sync", action="store_true", help="Sync to MotherDuck")
    parser.add_argument("--motherduck-db", default="echo_graph")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    if args.init:
        result = initialize_duckdb(args.duckdb_path, control_db=args.control_db, shards_glob=args.shards_glob)
        output = json.dumps(result, indent=2, default=str)
    elif args.reconcile:
        with duckdb_connection(args.duckdb_path) as con:
            recon = reconcile_sqlite_vs_duckdb(con, args.control_db)
        output = json.dumps(recon, indent=2, default=str)
    elif args.query:
        with duckdb_connection(args.duckdb_path) as con:
            rows = con.execute(args.query).fetchall()
            cols = [d[0] for d in con.description]
            output = json.dumps([dict(zip(cols, r)) for r in rows], indent=2, default=str)
    elif args.export_parquet:
        table = args.export_parquet
        out = Path(args.duckdb_path).parent / f"parquet/{table}.parquet"
        with duckdb_connection(args.duckdb_path) as con:
            cnt = export_table_to_parquet(con, table, out)
        output = json.dumps({"table": table, "rows": cnt, "path": str(out)})
    elif args.motherduck_sync:
        with duckdb_connection(args.duckdb_path) as con:
            ok = sync_to_motherduck(con, args.motherduck_db)
        output = json.dumps({"synced": ok})
    else:
        # Default: initialize if missing, show status
        p = Path(args.duckdb_path)
        if not p.exists():
            result = initialize_duckdb(args.duckdb_path, control_db=args.control_db, shards_glob=args.shards_glob)
            output = json.dumps(result, indent=2, default=str)
        else:
            with duckdb_connection(args.duckdb_path) as con:
                tables = con.execute(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema='main' ORDER BY 1"
                ).fetchall()
            output = json.dumps({"duckdb_path": str(p), "tables": [t[0] for t in tables]})

    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
