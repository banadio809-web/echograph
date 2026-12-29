# ADR-0002: MotherDuck/DuckDB Analytical Layer for EchoGraph

**Status:** Accepted
**Date:** 2026-12-29
**Deciders:** EchoGraph maintainers

## Context

EchoGraph currently uses a hybrid storage stack (ADR-0001):

1. **SQLite control plane** (`control.sqlite3`) — OLTP for jobs, leases, artifacts,
   audit runs, outbox events. 18 tables, ~85 blobs, ~44 audit runs.
2. **SQLite graph shards** (`graph.sqlite3` per audit run) — 24 tables each,
   ~41 shards with 1–7 rows each (early stage). Schema: plugins, symbols,
   entry_points, call_edges, finding_occurrences, gate_decisions, receipts.
3. **Content-addressed blob store** (filesystem `blobs/sha256/...`) — plugin archives.
4. **Parquet staging** — optional hook in `storage_adr.py` for bulk ingestion,
   but pyarrow not installed and staging dir empty.
5. **DuckDB** — `wp_audit.duckdb` exists but created with a newer DuckDB version
   than 1.5.6 can read (blocked).

The gap: **analytical queries** across findings, candidates, obligations, and
advisory feeds require joins across shards that SQLite handles poorly at scale.
DuckDB provides columnar scanning, parallel SQL, and direct Parquet/JSONL access
without ETL. MotherDuck adds cloud sync/sharing for team collaboration.

## Decision

Adopt a **two-database architecture**:

1. **Keep SQLite control plane** (ADR-0001) for OLTP — transactions, leases,
   idempotency. Do not migrate; SQLite handles single-writer concurrency well.
2. **Add DuckDB analytical layer** (`duckdb/` directory) — columnar store for
   findings, candidates, obligations, advisory feeds, and cross-shard queries.
   Reads from SQLite via the `sqlite` extension or from Parquet staging.
3. **MotherDuck optional** — only for team sync/sharing; local DuckDB file is
   the source of truth by default.

### Data flow

```
SQLite control plane (OLTP)
  │  export (parquet or sqlite_attach)
  ▼
DuckDB analytical database (duckdb/echo_graph.duckdb)
  ├─ findings         (one row per scanner finding)
  ├─ candidates       (one row per candidate with taint mask, guard state)
  ├─ obligations      (one row per obligation from candidate)
  ├─ advisory_feeds   (OSV/WordFence/Patchstack/WPScan entries)
  ├─ enriched_findings (findings LEFT JOIN advisories)
  └─ cross_shard_view (UNION ALL over all graph.sqlite3 shards)
  │
  ├─ optional: MotherDuck sync (cloud, team sharing)
  └─ optional: Parquet exports for downstream tools
```

### Schema (DuckDB)

All tables use the same entity IDs as SQLite (domain-separated SHA-256, see
`storage_adr.py::domain_hash`). Types map: BLOB→BLOB, TEXT→VARCHAR, INTEGER→BIGINT,
REAL→DOUBLE, JSON→JSON.

```sql
-- Findings (from scanner)
CREATE TABLE findings (
    candidate_id     VARCHAR PRIMARY KEY,
    slug             VARCHAR NOT NULL,
    version          VARCHAR NOT NULL,
    artifact_sha256  VARCHAR NOT NULL,
    sink_function    VARCHAR,
    sink_file        VARCHAR,
    sink_line        INTEGER,
    source_expr      VARCHAR,
    taint_mask       INTEGER,
    guard_level      INTEGER,
    nonce_verified   BOOLEAN,
    privilege_tier   INTEGER,
    severity         VARCHAR,
    confidence       REAL,
    scan_run_id      VARCHAR,
    created_at       TIMESTAMP
);

-- Candidates (echo graph level)
CREATE TABLE candidates (
    candidate_id     VARCHAR PRIMARY KEY,
    slug             VARCHAR NOT NULL,
    version          VARCHAR NOT NULL,
    artifact_sha256  VARCHAR NOT NULL,
    origin           VARCHAR,  -- "go_scan" | "echo_spider" | "evidence_merge"
    signal_level     VARCHAR,  -- "candidate" | "verified_violation"
    entrypoint_kind  VARCHAR,
    entrypoint_id    VARCHAR,
    sink_kind        VARCHAR,
    guard_summary    VARCHAR,
    obligations_json JSON,
    created_at       TIMESTAMP
);

-- Obligations (closure-ready)
CREATE TABLE obligations (
    obligation_id    VARCHAR PRIMARY KEY,
    candidate_id     VARCHAR REFERENCES candidates(candidate_id),
    kind             VARCHAR,  -- authorization|confidentiality|state_transition|value_conservation
    description      VARCHAR,
    status           VARCHAR,  -- open|confirmed|refuted
    binding          VARCHAR,  -- lab_id
    verified         BOOLEAN DEFAULT FALSE,
    receipt          VARCHAR
);

-- Advisory feeds (OSV/WordFence/Patchstack/WPScan)
CREATE TABLE advisory_entries (
    advisory_id      VARCHAR,
    source           VARCHAR,  -- osv|wordfence|patchstack|wpscan
    summary          VARCHAR,
    severity         DOUBLE,
    cvss_vector      VARCHAR,
    patched_versions VARCHAR[],  -- array
    vulnerable_ranges VARCHAR[],
    cve              VARCHAR,
    aliases          VARCHAR[],
    published_at     TIMESTAMP,
    PRIMARY KEY (source, advisory_id)
);

-- Enriched findings (findings LEFT JOIN advisory_entries on slug+version)
CREATE TABLE enriched_findings AS
SELECT f.*, a.advisory_id, a.source, a.severity AS advisory_cvss,
       a.patched_versions, a.vulnerable_ranges
FROM findings f
LEFT JOIN advisory_entries a
  ON a.plugin_slug = f.slug
 AND f.version IN (SELECT unnest(a.vulnerable_ranges))
WHERE a.advisory_id IS NOT NULL;
```

### Migration path from SQLite

1. **Control plane** — leave in SQLite. DuckDB attaches read-only via
   `ATTACH 'control.sqlite3' AS control (TYPE sqlite);`
2. **Graph shards** — export each `graph.sqlite3` table to Parquet, or attach
   all shards via `sqlite` extension and `CREATE VIEW ... AS SELECT * FROM
   sqlite_scan('shard', 'table')`. DuckDB reads many SQLite files in parallel.
3. **Initial backfill** — script `tools/migrate_sqlite_to_duckdb.py` exports all
   tables from control + all shards into DuckDB tables. Idempotent (re-run
   overwrites by primary key).
4. **Ongoing** — scanner pipeline writes to both: SQLite (control) and DuckDB
   (analytics). DuckDB is the query surface; SQLite remains the source of truth
   for jobs/leases.

### MotherDuck integration

- **Default:** local DuckDB file (`duckdb/echo_graph.duckdb`). No cloud dependency.
- **Optional sync:** `duckdb` extension `motherduck` — `ATTACH 'md:my_db' AS md;`
  for cloud replication. Only enabled when `MOTHERDUCK_TOKEN` env is set and
  `WP_AUDIT_MOTHERDUCK=1`.
- **Sharing:** MotherDuck shares for team review of enriched findings. Never
  contains secrets (blobs stay local).

### Feature flags

- `WP_AUDIT_DUCKDB=1` — enable DuckDB analytical layer (default off during
  migration; on after backfill validated)
- `WP_AUDIT_MOTHERDUCK=1` — enable MotherDuck cloud sync (default off)
- `WP_AUDIT_DUCKDB_PARQUET=1` — write Parquet exports alongside DuckDB

### Performance expectations

- 3,156 plugins, ~10K findings: DuckDB queries in <1s (columnar scan).
- Cross-shard joins (findings × advisories × obligations): DuckDB does hash
  joins in parallel; SQLite would require 41 separate queries + app-level merge.
- Parquet scan of 10K findings: ~50MB, <100ms.

### Consequences

- **Positive:** analytical queries become SQL instead of app-level loops; DuckDB
  reads Parquet/JSONL directly (no pyarrow needed for JSONL); MotherDuck optional
  for team; keeps SQLite OLTP intact.
- **Negative:** dual-write complexity (SQLite + DuckDB); migration script needed;
  DuckDB version pinning (file format compat — existing wp_audit.duckdb must be
  recreated with 1.5.6).
- **Risk:** dual-write drift — mitigate with reconciliation job that compares
  row counts and checksums between SQLite and DuckDB on each pipeline run.

## Alternatives considered

- **Full migration to DuckDB:** rejected — DuckDB is not a transactional OLTP
  database; job leases and idempotency need SQLite's ACID guarantees.
- **Just Parquet:** rejected — Parquet is stateless; need a query engine (DuckDB)
  to join across shards.
- **Stay in SQLite:** rejected — cross-shard analytical queries are slow in
  SQLite (41 ATTACHes, no columnar scan, no parallel hash joins).

## Implementation

1. `tools/migrate_sqlite_to_duckdb.py` — backfill script (SQLite → DuckDB).
2. `cog4_gates/duckdb_layer.py` — DuckDB connection helper, table schemas,
   enrichment queries, feature flag check.
3. Wire into pipeline: `wp_audit_harness/pipeline.py` writes to DuckDB after
   evidence merge (behind flag).
4. Reconciliation: `cog7_seven/reconcile.py` — compares SQLite vs DuckDB counts.
5. Tests: `tests/test_duckdb_layer.py` — schema creation, insert/query, attach
   sqlite, parquet write/read, reconciliation.
