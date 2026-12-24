---
sessionId: session-261222-010731-pwbq
---

# Requirements

### Goal
Implement and integrate `docs/adr/ADR-0001-storage-architecture.md` as the canonical storage lifecycle for single and batch audits, rather than leaving its helpers as an optional sidecar.

### Scope and acceptance
- Default runtime home is `./var/wp-audit-harness`, overridable by `WPHARNESS_HOME` and an explicit CLI/config path.
- Audit artifacts and run state have canonical owners: `control.sqlite3` for control and review events, one SQLite graph shard per run, DuckLake/Parquet for corpus facts, and a content-addressed blob store for large immutable files.
- Cogs write through shared storage ports; existing `out_dir` reports remain compatible exports, not a second source of truth.
- Runs are reproducible and idempotent, stage failure is recorded, and DuckLake batches are validated, committed by one ingester, and queryable across audit runs.
- Search/vector indexes remain rebuildable derivatives; backup, restore, compaction, and orphan scans are operable and verifiable.

### Out of scope
Hosted or multi-host storage, distributed consensus, a message broker, S3 migration, and embedding model selection remain deferred as specified by the ADR.

# Technical Design

### Current Implementation
`wp_audit_harness/storage_adr.py` provides the `WPHARNESS_HOME` layout, `BlobStore`, partial `ControlDB`, graph finalization, and JSONL/optional Parquet staging. `cog1_intake/pipeline.py` only uses it when explicitly passed a home and only stores staged ZIPs. `wp_audit_harness/pipeline.py` creates the ADR run record in `_finalize_adr_run()` after a return; it does not ingest corpus batches, and its artifact ID/hash and size handling do not preserve Cog 1’s registered artifact identity. The CLI does not expose the home setting.

`wp_audit_harness/registry.py` has its own `plugin_versions`/`version_files` database and `from_wpharness_home()` points to a separate `registry.db`, rather than the ADR’s single `control.sqlite3`. Cog 3 writes `cog3_graph/schema.sql` through `CodeGraphDB` with integer-local IDs; Cog 4 and Cog 5 retain their own database contracts. `tests/test_storage_adr.py` covers helper primitives but not a populated registry, native shard writes, DuckLake commits, or recovery.

### Key Decisions
- **Native storage ports:** initialize one storage context in the orchestrator and inject typed control, blob, graph-shard, and corpus ports into stages. Cogs write canonical facts through these interfaces; pipeline orchestration owns run lifecycle and cross-store sequencing.
- **Preserve user-facing outputs:** retain current Cog output files and `out_dir` reports as compatibility/inspection artifacts while ADR stores own canonical records; avoid independent dual-write authorities.
- **Offline-first dependencies:** keep DuckDB/Parquet support in a dedicated optional lakehouse extra, with a clear error when lake ingestion is requested without it. Keep SQLite/blob/control paths usable without a database server.
- **Single lake writer:** parallel audit workers may stage immutable batches, while one lock-protected ingester validates and commits them to DuckLake.

### Proposed Changes
Consolidate schema evolution, checksum-verified migrations, and control records in `ControlDB`; make the home-aware registry use that database while preserving explicitly configured legacy registry behavior where needed. Start an idempotent audit run using Cog 1’s actual artifact checksum and size, update status as stages complete/fail, and register blob/run events consistently.

Open Cog 3 directly on an active per-run shard and extend the shard contract for stable IDs, provenance, findings, gate decisions, state accesses, receipts, and FTS. Connect Cog 4/5 evidence writes to that shard without breaking their current read/API contracts. Finalize, integrity-check, checkpoint, hash, compress, register, and rehydrate shards with manifest verification.

Add a DuckLake catalog/dataset layer over the ADR’s SQLite metadata catalog and Parquet data path. Export control events and shard facts into versioned staging batches; validate schemas/checksums, reject invalid batches without partial commit, record ingest receipts, and make recommit idempotent. Connect corpus query paths to findings, artifacts, advisories, labels, and version diffs.

Build per-shard FTS5 and rebuildable vector/search indexes, persist embedding model provenance, and connect review/label/suppression events to reproducible training exports. Add coordinated backup/restore, compaction receipts, non-destructive orphan scans, data-quality checks, and migration/throughput metrics.

### Data Models / Contracts
- `StorageContext` is created once for a run and exposes `control`, `blobs`, `graph_for_run(...)`, and `corpus` ports.
- The control port owns artifact observation, job/run lifecycle, blob references, label/suppression events, and outbox records.
- The graph port owns the run manifest and local graph/findings/gate/receipt facts; finalization returns a verified shard/blob receipt.
- The corpus port stages rows by dataset and producer run, then validates and commits a batch ID through the single ingester; invalid batches receive rejection receipts.

### File Structure
- Extend `wp_audit_harness/storage_adr.py`; add `wp_audit_harness/storage_ports.py`, `wp_audit_harness/lakehouse.py`, and `wp_audit_harness/storage_ops.py` for shared contracts, DuckLake ingestion, and operations.
- Wire `wp_audit_harness/pipeline.py`, `wp_audit_harness/__main__.py`, `wp_audit_harness/batch.py`, `wp_audit_harness/registry.py`, and `cog1_intake/pipeline.py` to one runtime context and lifecycle.
- Evolve `cog3_graph/schema.sql`, `cog3_graph/db.py`, and `cog3_graph/indexer.py`; connect `cog4_gates/pipeline.py` and `cog5_agent/db.py` to shard storage while retaining current consumers.
- Update `pyproject.toml`, `README.md`, and `tests/test_storage_adr.py` plus focused pipeline, registry, shard, lakehouse, and operations tests.

### Architecture Diagram
```mermaid
graph LR
C[Cogs 1-6] --> P[Storage ports]
P --> D[Control SQLite]
P --> G[Per-run graph shards]
P --> B[Content-addressed blobs]
P --> S[Corpus staging batches]
S --> I[Single lake ingester]
I --> L[DuckLake and Parquet]
L --> X[Rebuildable search indexes]
```

### Risks
The current Cog 3 integer IDs and split Cog 4/5 databases must be migrated without changing existing consumers or losing receipt provenance. SQLite remains single-writer per database, so transactions must stay short and graph writes remain isolated per run. Optional DuckDB/Parquet dependencies and DuckLake extension setup must fail clearly rather than silently leaving a supposedly completed run unqueryable.

# Testing

### Validation Approach
Use temporary `WPHARNESS_HOME` directories and deterministic fixtures to validate fresh/upgrade migrations, full pipeline wiring, and storage recovery without relying on external services.

### Key Scenarios
- Repeated ingestion of the same archive records one content blob and stable artifact/run identities; existing skip and version-diff behavior reads from the canonical control database.
- Concurrent workers cannot claim the same job; expired leases are reclaimable; a failed stage leaves a failed/incomplete run rather than a false completion.
- A completed shard passes SQLite integrity and foreign-key checks, rehydrates to the manifest hash, and reproduces deterministic finding occurrence IDs.
- Valid corpus batches commit once; duplicate batch IDs are idempotent; invalid batches are rejected without partial lake changes; corpus joins return the fixture’s expected findings and labels.
- Deleting derived FTS/vector indexes and rebuilding them returns the same fixture results; backup/restore into a clean directory preserves control, catalog, Parquet, shard, and blob references.

### Edge Cases
Exercise interrupted blob writes, shard finalization, and lake commits; malformed batch schema/checksum; missing optional lakehouse dependencies; duplicate labels/events; and orphan scans in report-only mode.

# Delivery Steps

### ✓ Step 1: Route audit lifecycle through canonical control and blob ports
Single and batch runs use one configured runtime home and record artifact/run lifecycle in the canonical control database.

- Add typed storage ports/context and resolve the home from an explicit config/CLI path, `WPHARNESS_HOME`, or the ADR default in `wp_audit_harness/storage_ports.py`, `wp_audit_harness/pipeline.py`, `wp_audit_harness/__main__.py`, and `wp_audit_harness/batch.py`.
- Consolidate checksummed control-schema migrations and registry records in `wp_audit_harness/storage_adr.py` and `wp_audit_harness/registry.py`; keep explicitly configured legacy registry use compatible without making it the home-backed source of truth.
- Pass the context into `cog1_intake/pipeline.py`; store archives and source snapshots, and preserve the true SHA-256, byte size, artifact ID, and blob reference.
- Create audit-run/job records before stage execution, update stage/run status on success or failure, and emit idempotent outbox events; validate with duplicate-ingest, registry lookup, lease, and failure-lifecycle tests.

### ✓ Step 2: Persist Cog 3–5 evidence in deterministic per-run graph shards
Graph, gate, finding, and receipt evidence is written to an active shard and finalized as an immutable, verifiable run artifact.

- Evolve `cog3_graph/schema.sql` and `cog3_graph/db.py` for ADR IDs, provenance, run manifests, findings, gate decisions, state accesses, receipts, and local FTS while preserving existing query contracts.
- Update `cog3_graph/indexer.py` to write directly to the active run shard through the graph port; connect `cog4_gates/pipeline.py` and `cog5_agent/db.py` so their evidence joins the same canonical shard.
- Extend shard lifecycle in `wp_audit_harness/storage_adr.py` for checkpoint/finalize, manifest/hash verification, blob registration, compression metadata, and rehydration.
- Validate foreign keys/integrity, read-only consumer compatibility, per-run writer isolation, rehydrated hash equality, and deterministic occurrence IDs.

### * Step 3: Implement DuckLake staging, validation, and single-writer ingestion
Control events and graph facts become versioned corpus datasets that can be queried through DuckLake.

- Add the lakehouse dependency extra and implement catalog initialization/connection, dataset contracts, batch validation, rejection receipts, and a single-ingester lock in `wp_audit_harness/lakehouse.py`.
- Extend `write_staging_batch()` in `wp_audit_harness/storage_adr.py` to produce the ADR’s canonical Parquet batches with manifests/checksums and producer run IDs; retain a clear staging-only path when optional lakehouse components are unavailable.
- Export artifact, finding, observation, advisory, label, and version-diff facts from control and completed shards; record idempotent commit receipts and snapshot metadata.
- Validate duplicate commits, invalid-batch atomic rejection, serialized concurrent commits, and expected cross-dataset queries using a small synthetic corpus.

###   Step 4: Add rebuildable search and review feedback indexes
Review and search workflows consume canonical lake data while derived indexes can be discarded and rebuilt.

- Add per-shard FTS5 indexes and rebuild commands; add optional sqlite-vec local exact-search indexing with model ID/version, dimensions, entity ID, and text-hash provenance.
- Connect review queues, append-only label/suppression events, and training-export snapshots to canonical control events and DuckLake snapshot cutoffs.
- Keep index/search paths as derivatives in `WPHARNESS_HOME/indexes` and expose rebuild/query operations through the storage operations interface.
- Validate deterministic rebuild results and reproducible training exports at a fixed lake snapshot and label-event cutoff.

###   Step 5: Harden backups, restore, compaction, and storage operations
Operators can verify and recover the complete storage home and inspect maintenance signals without destructive cleanup.

- Add coordinated backup/restore, migration validation, compaction receipts, data-quality checks, and report-only orphan blob scanning in `wp_audit_harness/storage_ops.py` and the storage CLI entry point.
- Record shard/lake sizes, batch failures, ingest timing, file counts, backup/restore state, and migration-trigger metrics; retain ADR-deferred hosted-migration thresholds as observability only.
- Document `WPHARNESS_HOME`, DuckLake attach/reopen behavior, dependency installation, backup and restore, and supported maintenance commands in `README.md`.
- Validate clean-directory restore of control/catalog/Parquet/blobs, corruption detection, orphan reporting without deletion, and operation commands against temporary homes.