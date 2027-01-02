# ADR-0001: Storage Architecture for wp-audit-harness

Status: Accepted

Date: 2026-12-22

Decision: SQLite for control and per-artifact truth, DuckDB as the analytical engine, DuckLake with Parquet for corpus truth, a content-addressed blob store for large artifacts, and rustworkx plus custom dataflow code for graph execution. No additional database server is adopted now.

## 1. Problem

wp-audit-harness has five different storage workloads that are easy to accidentally force into one database:

1. **Control workload**: fetcher state, job claiming, leases, review queues, labels, suppressions, and event publication. Small rows, frequent writes, strict transactional behavior.
2. **Per-artifact graph workload**: code property graph nodes and edges, entry points, sources, sinks, call edges, dataflow summaries, gate decisions, and receipts for one plugin version. Point lookups, adjacency traversal, bulk insert during a run, then mostly immutable.
3. **Corpus workload**: findings, observations, symbols, entry points, advisories, patch changes, labels, embeddings, and cross-request state accesses across many plugins and versions. Wide scans, joins, aggregation, version comparison, and time travel.
4. **Blob workload**: plugin archives, source snapshots, compressed graph shards, raw traces, AST dumps, SARIF files, packets, screenshots, and HTTP captures. Large, immutable, hash-addressed.
5. **Derived workload**: full-text indexes, vector indexes, graph exports, dashboards, and search read models. Useful, disposable, and rebuildable from canonical data.

The storage design must remain offline-first and portable, support parallel workers on one host, preserve provenance for every finding, and leave a clean migration path if the system later becomes hosted or multi-host.

## 2. Goals

- Keep one canonical owner for every table and dataset.
- Make every audit run reproducible from artifact hash, harness version, ruleset version, graph schema version, and configuration hash.
- Make reruns idempotent.
- Allow parallel workers without making them contend for one graph database write lock.
- Preserve version history, fix and regression history, label history, and suppression history as append-only events.
- Query the whole corpus without loading full code graphs for every plugin version.
- Keep large or sensitive artifacts out of relational tables.
- Treat search, vector, and graph exploration indexes as rebuildable derivatives.
- Preserve an exit ramp to Postgres, object storage, LanceDB, ClickHouse, or a graph database only when measured triggers are met.

## 3. Non-goals

- No hosted multi-user database in the first architecture.
- No distributed consensus, sharded OLTP, or multi-region writes.
- No separate graph database as a second source of truth.
- No message broker until workers or consumers span hosts.
- No public code-search engine until corpus search becomes a product surface.
- No storing every raw dynamic trace event in the control database.
- No embedding model selection in this ADR. The storage contract records model identity and dimensions so the model can change.

## 4. Decision summary

| Layer | Technology | System of record for | Write pattern |
| --- | --- | --- | --- |
| Control plane | One SQLite file in WAL mode | Fetcher state, jobs, leases, review state, label events, outbox, blob manifest, ingest registry | Many short transactions, one writer at a time |
| Per-artifact graph | One SQLite shard per audit run | Code property graph, local findings, paths, gate decisions, receipts, local FTS | One worker writes, then shard is checkpointed, compressed, and treated as immutable |
| Corpus lakehouse | DuckDB querying DuckLake tables in Parquet | Cross-plugin and cross-version facts, observations, history, advisories, state accesses, embeddings | Workers stage batches, one ingester commits |
| Blob store | Content-addressed filesystem now, S3-compatible object storage later | Archives, source snapshots, graph shards, raw traces, exports, captures | Write once by SHA-256, verify on read |
| Graph execution | rustworkx plus custom adjacency and dataflow code | No canonical data | Load from shard, compute, write facts and receipts back |
| Search and vectors | SQLite FTS5 and sqlite-vec as derived indexes | No canonical data | Rebuild from shard or corpus data |

DuckDB is the analytical engine, not the corpus file format of record. DuckLake stores data as Parquet and metadata, snapshots, and schema history in a SQL catalog. The catalog starts as a separate SQLite file. If concurrent ingesters or hosted access become necessary, the catalog and control plane are the pieces that move to Postgres. Graph shards and Parquet data do not need to be redesigned for that move.

## 5. Runtime directory layout

The repository and runtime data are separate. Runtime data lives under `WPHARNESS_HOME`. The default is `./var/wp-audit-harness` for local development. A deployed single-host install should set `WPHARNESS_HOME` to an absolute path on local disk, not a network filesystem.

```text
$WPHARNESS_HOME/
  control/
    control.sqlite3
    backups/
      control-20261222T120000Z.sqlite3
  catalog/
    ducklake-catalog.sqlite3
    backups/
      ducklake-catalog-20261222T120000Z.sqlite3
  lake/
    data/
      DuckLake-managed Parquet files. Do not hand-edit.
  staging/
    parquet/
      <dataset>/
        <batch_id>/
          part-00000.parquet
          batch-manifest.json
    rejected/
      <batch_id>/
        batch-manifest.json
        validation-errors.jsonl
  shards/
    active/
      <job_id>/
        graph.sqlite3
        run-manifest.json
    completed/
      <run_id>/
        graph.sqlite3
        run-manifest.json
  blobs/
    sha256/
      ab/
        cd/
          <full_sha256>
    tmp/
    quarantine/
  inbox/
    artifacts/
    audit-results/
    trace-batches/
  work/
    jobs/
      <job_id>/
    sandboxes/
      <run_id>/
  indexes/
    vectors/
      <index_name>.sqlite3
    graph-exports/
      <export_id>/
    search/
      <index_name>/
  exports/
    sarif/
    jsonl/
    packets/
  receipts/
    ingest/
      <batch_id>.json
    backup/
      <backup_id>.json
    compaction/
      <compaction_id>.json
  locks/
    lake-ingester.lock
    compaction.lock
    backup.lock
  logs/
    harness.jsonl
  tmp/
```

Rules for the layout:

- `control/control.sqlite3` and `catalog/ducklake-catalog.sqlite3` are separate files. Control transactions must not block lakehouse catalog commits, and catalog maintenance must not block job claiming.
- `lake/data/` is managed by DuckLake. Application code writes through DuckDB and DuckLake APIs, never by dropping Parquet files into the managed tree.
- `staging/parquet/` is the only place workers write corpus batches. A batch is immutable after its manifest is written.
- `shards/active/` is ephemeral worker space. A completed shard is checkpointed, hashed, compressed if configured, copied into the blob store, and registered in the blob manifest. The completed directory can then be deleted by retention policy.
- `blobs/sha256/ab/cd/<full_sha256>` uses the first two and next two hex characters as fan-out directories. The storage key is identical if the blob store later moves to S3, R2, or MinIO.
- `indexes/` can be deleted without data loss. Anything that cannot be rebuilt does not belong there.
- `exports/` contains generated SARIF, JSONL, and disclosure packet drafts. Exports are outputs, not canonical storage.
- `work/sandboxes/` is untrusted execution space. Canonical databases and blob storage are not mounted writable into dynamic confirmation sandboxes.

Environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `WPHARNESS_HOME` | `./var/wp-audit-harness` | Runtime root |
| `WPHARNESS_CONTROL_DB` | `$WPHARNESS_HOME/control/control.sqlite3` | Control SQLite file |
| `WPHARNESS_CATALOG_DB` | `$WPHARNESS_HOME/catalog/ducklake-catalog.sqlite3` | DuckLake catalog |
| `WPHARNESS_LAKE_DATA` | `$WPHARNESS_HOME/lake/data` | DuckLake Parquet root |
| `WPHARNESS_BLOB_ROOT` | `$WPHARNESS_HOME/blobs` | Content-addressed blob root |
| `WPHARNESS_STAGING_ROOT` | `$WPHARNESS_HOME/staging` | Batch staging root |
| `WPHARNESS_WORK_ROOT` | `$WPHARNESS_HOME/work` | Ephemeral job and sandbox root |

## 6. Table ownership

Ownership rule: every table has exactly one writer role and one system of record. Other stores may hold exported copies, summaries, or indexes, but they do not become competing sources of truth.

### 6.1 Control SQLite: `control.sqlite3`

Owner: control plane services. Writers: fetcher, scheduler, review service, ingester registry, blob service. Readers: workers, dashboard, CLI, MCP server.

| Table | Purpose | Key columns |
| --- | --- | --- |
| `schema_migrations` | Applied control schema versions | `version`, `applied_at`, `checksum` |
| `plugins` | Current plugin directory state | `slug`, `current_version`, `last_checked_at`, `next_check_at`, `status` |
| `fetcher_state` | Per-source fetch cursors and validators | `source`, `slug`, `etag`, `last_modified`, `last_success_at`, `consecutive_failures` |
| `artifacts` | One row per distinct artifact content | `artifact_id`, `sha256`, `size_bytes`, `media_type`, `first_seen_at`, `last_seen_at` |
| `artifact_observations` | Append-only sightings of slug and version pointing at content | `observation_id`, `slug`, `version`, `artifact_id`, `upstream_last_updated`, `observed_at`, `source` |
| `jobs` | Work queue and leases | `job_id`, `job_type`, `artifact_id`, `priority`, `status`, `lease_owner`, `lease_expires_at`, `attempt_count`, `idempotency_key`, `payload_json` |
| `job_events` | Append-only job lifecycle | `event_id`, `job_id`, `event_type`, `actor`, `created_at`, `payload_json` |
| `audit_runs` | Operational run registry | `run_id`, `artifact_id`, `slug`, `version`, `profile`, `harness_version`, `ruleset_version`, `graph_schema_version`, `config_hash`, `status`, `shard_blob_sha256` |
| `review_items` | Current review queue projection | `review_item_id`, `finding_occurrence_id`, `status`, `assignee`, `priority`, `updated_at` |
| `label_events` | Append-only human and automated labels | `label_event_id`, `subject_type`, `subject_id`, `label`, `actor_type`, `actor_id`, `reason_code`, `created_at`, `payload_json` |
| `suppression_events` | Append-only suppression creation and expiry | `suppression_event_id`, `finding_fingerprint`, `action`, `scope`, `expires_at`, `actor_id`, `created_at` |
| `blobs` | Blob manifest | `sha256`, `size_bytes`, `media_type`, `compression`, `storage_key`, `created_at`, `verified_at` |
| `blob_refs` | Why a blob exists | `sha256`, `owner_type`, `owner_id`, `role`, `created_at` |
| `ingest_batches` | Corpus batch registry | `batch_id`, `dataset`, `schema_version`, `row_count`, `checksum`, `status`, `ducklake_snapshot_id`, `created_at`, `committed_at` |
| `outbox_events` | Transactional event publication | `event_id`, `aggregate_type`, `aggregate_id`, `event_type`, `schema_version`, `payload_json`, `created_at`, `published_at`, `attempt_count` |

Views:

- `label_current`: latest label per subject, derived from `label_events`.
- `suppression_current`: active suppressions derived from `suppression_events`.
- `job_ready`: queued jobs whose dependencies are satisfied and whose lease is absent or expired.

Control SQLite settings:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = FULL;
PRAGMA temp_store = MEMORY;
```

Job claiming uses a short `BEGIN IMMEDIATE` transaction. Workers never hold a control write transaction while parsing, running PHP, calling a model, or waiting on the network.

### 6.2 Per-artifact graph shard: `graph.sqlite3`

Owner: the audit run that created the shard. Writer: one worker process. Readers: triage, gate evaluation, packet drafting, corpus extraction, later rehydration from blob storage.

| Table | Purpose | Key columns |
| --- | --- | --- |
| `shard_manifest` | Single-row shard identity | `run_id`, `artifact_id`, `slug`, `version`, `graph_schema_version`, `harness_version`, `ruleset_version`, `config_hash`, `created_at` |
| `schema_migrations` | Shard schema version | `version`, `applied_at`, `checksum` |
| `files` | Source files in the artifact | `file_id`, `relative_path`, `sha256`, `language`, `size_bytes`, `line_count`, `parse_status` |
| `symbols` | Classes, functions, methods, closures, hooks, routes | `symbol_id`, `kind`, `fq_name`, `display_name`, `file_id`, `start_byte`, `end_byte`, `signature_hash`, `body_hash` |
| `nodes` | Code property graph nodes | `node_id`, `kind`, `file_id`, `symbol_id`, `start_byte`, `end_byte`, `start_line`, `start_col`, `end_line`, `end_col`, `operator`, `payload_json` |
| `edges` | Code property graph edges | `src_node_id`, `dst_node_id`, `kind`, `ordinal`, `context_hash`, `payload_json` |
| `entrypoints` | WordPress and HTTP entry points | `entrypoint_id`, `kind`, `name`, `symbol_id`, `node_id`, `auth_context`, `capability`, `nonce_context` |
| `sources` | Taint sources | `source_id`, `node_id`, `source_kind`, `trust_level`, `payload_json` |
| `sinks` | Security sinks | `sink_id`, `node_id`, `sink_kind`, `symbol_id`, `payload_json` |
| `function_summaries` | Interprocedural summary identity | `summary_id`, `symbol_id`, `summary_kind`, `input_port`, `output_port`, `payload_json` |
| `summary_edges` | Source-to-sink and port-to-port summary flow | `src_summary_id`, `dst_summary_id`, `kind`, `guard_summary`, `payload_json` |
| `findings_local` | Findings in this artifact | `finding_occurrence_id`, `finding_fingerprint`, `pattern_fingerprint`, `rule_id`, `source_node_id`, `sink_node_id`, `path_id`, `severity`, `confidence`, `status` |
| `finding_paths` | Path identity and summary | `path_id`, `finding_occurrence_id`, `path_hash`, `length`, `guard_summary`, `payload_json` |
| `finding_path_steps` | Ordered path evidence | `path_id`, `step_index`, `node_id`, `edge_kind`, `symbol_id` |
| `gate_decisions` | Deterministic false-positive and eligibility gates | `gate_decision_id`, `subject_type`, `subject_id`, `gate_id`, `decision`, `reason_code`, `evidence_json`, `receipt_id` |
| `state_accesses_local` | Dynamic or static state reads and writes | `state_access_id`, `request_id`, `sequence`, `state_kind`, `state_key`, `access_kind`, `symbol_id`, `node_id` |
| `receipts` | Stage receipts | `receipt_id`, `stage`, `input_hash`, `output_hash`, `tool_name`, `tool_version`, `status`, `started_at`, `finished_at`, `payload_json` |
| `fts_code` | FTS5 virtual table for code and comments | `file_id`, `symbol_id`, `relative_path`, `content` |

Required indexes:

- `edges(src_node_id, kind, dst_node_id)`
- `edges(dst_node_id, kind, src_node_id)`
- `nodes(file_id, start_byte, end_byte)`
- `nodes(symbol_id, kind)`
- `symbols(fq_name, kind)`
- `findings_local(rule_id, status)`
- `gate_decisions(subject_type, subject_id, gate_id)`

Shard finalization sequence:

1. Finish all writes.
2. Run integrity and foreign-key checks.
3. Checkpoint WAL.
4. Create a clean copy with `VACUUM INTO`.
5. Hash the clean copy.
6. Compress with zstd if the blob role requires it. The manifest records both uncompressed hash and stored blob hash when they differ.
7. Put the blob into content-addressed storage.
8. Register `blobs`, `blob_refs`, and `audit_runs.shard_blob_sha256` in control SQLite.
9. Emit an outbox event for corpus extraction.

### 6.3 Corpus lakehouse: DuckLake tables

Owner: lake ingester. Writers: one ingester process. Readers: DuckDB analytical queries, dashboard exports, model training exports, MCP analytical tools.

| Dataset | Grain | Purpose |
| --- | --- | --- |
| `artifacts` | One row per artifact content | Corpus copy of artifact identity and size |
| `artifact_observations` | One row per sighting | Slug, version, upstream timestamps, source, observed time |
| `plugin_versions` | One row per slug, version, artifact | Version timeline and re-release detection |
| `audit_runs` | One row per run | Harness, ruleset, schema, profile, status, duration, shard reference |
| `finding_occurrences` | One row per logical finding in one artifact | Stable occurrence identity across reruns |
| `finding_observations` | One row per run observing an occurrence | Status, confidence, severity, gate outcome, first and last observed logic |
| `finding_fingerprints` | One row per fingerprint | Rule, slug scope, sink symbol, source kind, sink kind, pattern fingerprint |
| `symbols_summary` | One row per symbol in one artifact | Signature hash, body hash, file path, kind, fully qualified name |
| `entrypoints` | One row per entry point in one artifact | Hook, AJAX action, REST route, shortcode, block, cron, CLI, auth context |
| `sources_summary` | One row per source fact | Source kind, trust level, symbol, file path |
| `sinks_summary` | One row per sink fact | Sink kind, symbol, file path |
| `call_edges_summary` | One row per caller and callee pair in one artifact | Call graph correlation without full node graph |
| `summary_edges` | One row per interprocedural summary edge | Dataflow summaries for cross-version and cross-plugin correlation |
| `state_accesses` | One row per state read, write, or delete fact | Options, transients, post meta, user meta, sessions, cookies, custom tables, files |
| `trace_runs` | One row per dynamic confirmation run | Sandbox image, WordPress version, PHP version, scenario, outcome |
| `request_events` | One row per HTTP or CLI request in a trace | Route, actor role, status, sequence, timing, state access count |
| `gate_decisions` | One row per gate decision | Precision analysis by gate, rule, reason code, and ruleset version |
| `label_events` | One row per label event | Training labels and reviewer agreement |
| `suppression_events` | One row per suppression event | Suppression scope, expiry, and later regression checks |
| `advisories` | One row per advisory | Source, advisory ID, title, severity, published time, references |
| `advisory_affected_versions` | One row per affected range | Slug, introduced version, fixed version, affected range expression |
| `version_diffs` | One row per changed file, symbol, entry point, or finding | Added, removed, and changed facts between versions |
| `embeddings` | One row per entity, model, and text hash | Vector values, model ID, model version, dimensions, entity reference |
| `ingest_batches` | One row per committed batch | Dataset, schema version, row count, checksum, snapshot ID |
| `data_quality_results` | One row per validation check | Check name, dataset, batch, status, observed value, threshold |

Corpus retention rule: DuckLake holds extracted facts and summary edges for the whole corpus. It does not hold every AST or code property graph node for every version by default. Full graphs remain in compressed shards in blob storage and are rehydrated for a specific artifact when deep analysis is needed.

Initial physical design:

- No partitioning for small dimension and finding tables until file count or scan cost proves a need.
- Sort `finding_occurrences` and `finding_observations` by `slug`, `version`, `rule_id`, and `finding_fingerprint`.
- Sort `symbols_summary`, `entrypoints`, `sources_summary`, and `sinks_summary` by `slug`, `version`, and `fq_name` or fact kind.
- Partition `state_accesses` and `request_events` by month of event date only after monthly volume makes unpartitioned scans wasteful. Sort within partition by `slug`, `artifact_id`, and `sequence`.
- Partition `embeddings` by `model_id` when more than one embedding model is retained. Sort by `entity_type` and `entity_id`.
- Compact small files on a schedule. Compaction is a maintenance job with its own receipt, not a side effect of ordinary queries.

### 6.4 Blob store

Owner: blob service. Writers: fetcher, shard finalizer, trace collector, exporter. Readers: workers and services that verify hash before use.

Blob roles:

- `plugin_archive`
- `source_snapshot`
- `graph_shard_sqlite`
- `graph_shard_sqlite_zstd`
- `raw_trace_parquet`
- `ast_dump`
- `sarif`
- `jsonl_export`
- `disclosure_packet`
- `http_capture`
- `screenshot`
- `sandbox_log`

Blob write protocol:

1. Write to `blobs/tmp/<uuid>.partial`.
2. Flush and fsync the file.
3. Compute SHA-256 while writing or by rereading the temporary file.
4. Rename to `blobs/sha256/ab/cd/<full_sha256>` if absent.
5. If present, verify size and discard the temporary file.
6. Register manifest and references in control SQLite.
7. Emit a receipt containing hash, size, media type, compression, storage key, and role.

A blob with no references is not deleted immediately. Garbage collection requires a grace period, a manifest scan, and a receipt listing candidate hashes.

### 6.5 Derived indexes

| Index | Built from | Canonical | Rebuild trigger |
| --- | --- | --- | --- |
| Per-shard FTS5 | Shard files and symbols | No, shard tables are canonical | Shard creation or schema change |
| Corpus text index | DuckLake snippets, symbols, advisories | No | Batch ingest or relevance change |
| sqlite-vec index | DuckLake `embeddings` | No | Model change, entity set change, index corruption |
| LanceDB index, if adopted later | DuckLake `embeddings` and snippet metadata | No | Model change or ANN parameter change |
| Graph export | One shard or selected corpus summary edges | No | Exploration session or schema change |
| Dashboard aggregates | DuckLake tables | No | Ingest batch or metric definition change |

## 7. ID rules

### 7.1 Encoding

- Hash IDs are SHA-256 values stored as 32-byte BLOBs in SQLite and BLOB values in DuckLake.
- JSON, SARIF, logs, and CLI output use lowercase hex.
- External display IDs use a type prefix plus full hex when precision matters: `art_<hex>`, `node_<hex>`, `occ_<hex>`, `fp_<hex>`.
- Short display IDs may show the first 12 hex characters, but short IDs are never stored as join keys.
- UUIDv7 is used for time-ordered operational IDs: jobs, runs, events, batches, receipts, and label events. UUIDv7 values are stored as 16-byte BLOBs in SQLite and UUID values in DuckLake where supported. External form is the canonical UUID string.
- Timestamps are UTC. SQLite stores integer epoch microseconds. JSON uses ISO 8601 UTC. DuckLake uses timestamp with time zone.
- Slugs are lowercase. Relative paths use POSIX separators, no leading slash, no `.` or `..` segments, and Unicode NFC normalization.
- PHP class, function, interface, trait, and method names are canonicalized to lowercase for identity because PHP treats those names case-insensitively. Display names preserve original case. Variable names, array keys, hook names, option names, and route names preserve case unless a specific WordPress API defines otherwise.

### 7.2 Hash construction

All deterministic hash IDs use domain separation:

```text
sha256("wpharness:v1:<entity_type>" + "\0" + field_1 + "\0" + field_2 + ...)
```

Fields are encoded as UTF-8 after the normalization rules for that field. Binary hash fields are inserted as raw bytes, not hex, when the schema contract says the field is binary. The contract for each ID lists field order exactly. Changing field order or normalization requires a new ID version.

### 7.3 Entity IDs

| ID | Derivation | Stability rule |
| --- | --- | --- |
| `artifact_id` | SHA-256 bytes of the artifact archive or canonical source snapshot | Identifies content, not slug or version |
| `plugin_version_key` | Hash of slug, upstream version string, and `artifact_id` | Distinguishes a re-released version with changed content |
| `file_id` | Hash of `artifact_id`, relative path, and file SHA-256 | Stable within one artifact |
| `symbol_id` | Hash of `artifact_id`, symbol kind, canonical fully qualified name, and disambiguator | Named symbols use canonical name. Closures and anonymous classes use file path plus start and end byte |
| `node_id` | Hash of `artifact_id`, graph schema major version, relative path, node kind, start byte, end byte, and structural AST path | Changes intentionally when graph schema major version changes |
| `edge_id` | Hash of source node ID, destination node ID, edge kind, ordinal, and context hash | Stable for the same shard graph |
| `entrypoint_id` | Hash of `artifact_id`, entrypoint kind, canonical entrypoint name, and symbol ID | Hook and route identity survives line movement |
| `pattern_fingerprint` | Hash of rule ID, source kind, sink kind, normalized summary flow, and guard class | Cross-plugin pattern identity, no slug |
| `finding_fingerprint` | Hash of slug, rule ID, sink symbol canonical name, source kind, sink kind, and normalized summary flow | Stable across versions when the vulnerable sink and flow remain the same |
| `finding_occurrence_id` | Hash of finding fingerprint and `artifact_id` | One logical finding in one artifact, stable across reruns |
| `finding_observation_id` | Hash of occurrence ID, run ID, and ruleset version | One run observing the occurrence |
| `path_id` | Hash of occurrence ID and ordered summary edge IDs or node IDs | Evidence path identity |
| `state_access_id` | Hash of run ID, request ID, sequence, state kind, state key, and access kind | Dynamic facts are run-scoped |
| `embedding_id` | Hash of entity type, entity ID, model ID, model version, and text hash | Re-embedding with a new model creates a new row |
| `blob_id` | SHA-256 bytes of stored blob content | Content identity |
| `idempotency_key` | Hash of job type, artifact ID, profile, harness version, ruleset version, graph schema version, and config hash | Prevents duplicate completed work for the same inputs |

Line numbers are evidence, not identity, for findings and symbols. A patch that only moves code should not create a new finding fingerprint. A patch that changes the sink symbol, source kind, sink kind, or normalized flow may create a new fingerprint, and version diff logic must link old and new fingerprints when they represent the same issue.

### 7.4 Version fields on every fact

Every corpus fact row carries the provenance needed to interpret it:

- `artifact_id`
- `slug`
- `version`
- `run_id` when produced by a run
- `harness_version`
- `harness_commit`
- `ruleset_version`
- `graph_schema_version`
- `contract_schema_version`
- `observed_at`
- `ingest_batch_id`

Rows that describe upstream reality also carry upstream timestamps separately from observation timestamps. Advisory publication time, plugin last-updated time, fetch time, audit time, and label time are different facts and must not be collapsed into one timestamp.

## 8. Adapter contracts and receipts

Storage access goes through adapters. Pipeline stages do not open arbitrary database files or write Parquet directly into the lake.

| Adapter | Operations | Receipt contents |
| --- | --- | --- |
| `ArtifactStore` | `put_blob`, `get_blob`, `verify_blob`, `link_blob_ref` | Blob hash, size, media type, compression, storage key, role, verified status |
| `ControlStore` | `claim_job`, `heartbeat_job`, `complete_job`, `fail_job`, `append_label`, `append_outbox` | Job or event ID, prior status, new status, lease owner, attempt count, idempotency key |
| `GraphShardWriter` | `create_shard`, `write_files`, `write_symbols`, `write_nodes`, `write_edges`, `finalize_shard` | Run ID, artifact ID, node count, edge count, symbol count, shard hash, schema version |
| `GraphShardReader` | `load_adjacency`, `load_symbols`, `load_findings`, `load_paths` | Shard hash, rows loaded, graph schema version, load duration |
| `LakeIngester` | `validate_batch`, `commit_batch`, `reject_batch`, `compact_dataset` | Batch ID, dataset, schema version, row count, checksum, snapshot ID, rejected row count |
| `GraphEngine` | `build_graph`, `reachability`, `strongly_connected_components`, `shortest_path` | Input shard hash, node count, edge count, algorithm, result count, duration |
| `SearchIndex` | `rebuild_fts`, `rebuild_vector_index`, `query` | Source snapshot or shard hash, document or vector count, model ID when relevant, index version |

Receipt shape:

```json
{
  "receipt_id": "0190...",
  "operation": "lake.commit_batch",
  "status": "succeeded",
  "actor": "lake-ingester",
  "started_at": "2026-12-22T12:00:00Z",
  "finished_at": "2026-12-22T12:00:03Z",
  "schema_version": 1,
  "tool_version": "wp-audit-harness 0.1.0",
  "input_hashes": ["<sha256 hex>"],
  "output_hashes": ["<sha256 hex>"],
  "row_counts": {"finding_observations": 128},
  "snapshot_id": 42,
  "error_code": null
}
```

Receipt rules:

- A stage is not complete until its receipt is written.
- Receipts are append-only. A retry creates a new receipt linked to the same idempotency key.
- A failed validation receipt must name the dataset, batch, schema version, and first failing check.
- Receipts never contain secrets, raw credentials, session cookies, or unredacted dynamic trace payloads.

## 9. Write paths

### 9.1 Fetch and intake

1. Fetcher checks upstream metadata and records `artifact_observations`.
2. New content is written to the blob store by hash.
3. Control SQLite records artifact, observation, blob manifest, and blob reference in one transaction.
4. Scheduler creates an audit job with a deterministic idempotency key.
5. Outbox event `artifact.ready` is written in the same control transaction.

### 9.2 Audit run

1. Worker claims a job with a lease.
2. Worker creates `shards/active/<job_id>/graph.sqlite3`.
3. Intake, eligibility, graph building, gates, triage, and dedupe write to the shard and stage receipts.
4. Worker finalizes the shard and puts it in blob storage.
5. Worker stages corpus Parquet batches under `staging/parquet/<dataset>/<batch_id>/`.
6. Worker completes the job in control SQLite and writes outbox events for staged batches.
7. Lake ingester validates and commits batches one dataset at a time.

Workers do not write DuckLake directly. This keeps DuckDB and DuckLake writes behind one ingester even when many audit workers run in parallel.

### 9.3 Dynamic confirmation

1. Sandbox runs with no writable mount for control, catalog, lake, or blob storage.
2. Raw trace output is collected as files and put into blob storage.
3. Trace summaries and state accesses are staged as Parquet batches.
4. Confirmation outcome is recorded as a finding observation and label-like evidence event, not by overwriting the static finding.

### 9.4 Labels and suppressions

1. Review action appends `label_events` or `suppression_events` in control SQLite.
2. Current-state views update immediately for the review queue.
3. Outbox event stages the same event for DuckLake ingest.
4. Training exports read label events as of a snapshot, so a model dataset can be reproduced later.

## 10. Schema evolution

- Control and shard schemas use numbered forward migrations with checksums.
- A shard records its graph schema version. Readers support the current major version and the previous major version during transition.
- Corpus datasets use contract schema versions. Additive nullable columns are preferred. Renames and type changes require a new dataset version or a DuckLake schema evolution plan with backfill and validation.
- JSON payload columns require a payload schema version inside the payload or a sibling column.
- Enum values are text with check constraints in SQLite and validated value sets in Parquet contracts.
- Every Parquet batch manifest records dataset, schema version, row count, file list, file hashes, producer run IDs, and creation time.

## 11. Backup and restore

Canonical backup set:

- `control.sqlite3` online backup
- `ducklake-catalog.sqlite3` online backup
- DuckLake Parquet data tree
- Blob store
- ADR and schema contracts from the repository

Backup rules:

- Use SQLite online backup or `VACUUM INTO`. Do not copy a live WAL database file by itself.
- Catalog backup and Parquet tree snapshot must be taken as a coordinated set. The backup receipt records catalog hash, snapshot IDs, blob manifest count, and Parquet file count.
- Derived indexes are not backed up.
- Restore test must prove job claiming, shard rehydration, DuckLake snapshot query, blob verification, and label current view reconstruction.
- Backup retention and encryption are deployment policy. Source code and trace blobs may contain sensitive material, so backup storage must be treated as sensitive.

## 12. Security boundaries

- Plugin archives and source trees are untrusted input. Extraction must prevent path traversal, symlink escape, device files, and decompression bombs.
- Blob storage keys are hashes, never upstream filenames.
- Dynamic sandboxes receive copies or read-only mounts of the artifact under test. They do not receive control, catalog, lake, or blob credentials.
- Trace collection redacts cookies, authorization headers, passwords, salts, and WordPress configuration secrets before corpus ingest.
- Database files and blob directories use restrictive permissions on shared hosts.
- MCP and dashboard read paths use read-only connections where possible. Analytical tools do not get lake write access.

## 13. Alternatives considered

### Postgres as the only database

Postgres can handle control data, job queues, full-text search, pgvector, and graph queries through extensions. It is the best hosted alternative. It is rejected as the starting point because it adds a server, weakens portable per-run artifacts, and still does not replace DuckDB for corpus analytics. Postgres remains the migration target for control and catalog when multi-host writes or hosted review become real.

### Dedicated graph database

Neo4j, Memgraph, and LadybugDB offer graph query ergonomics. They are rejected as canonical storage because graph data would need synchronization with receipts, labels, findings, and version history. Embedded graph lineage also carries maintenance risk, shown by Kuzu being archived and continued through forks. A graph database may be used later as a derived exploration export.

### ClickHouse instead of DuckDB

ClickHouse is strong for concurrent analytical serving and high-rate ingestion. It is rejected now because it adds a server, row updates and deletes are comparatively expensive, and the current workload is batch audit plus analytical queries on one host. DuckDB plus DuckLake matches the embedded and offline-first shape.

### LanceDB instead of sqlite-vec

LanceDB is embedded, versioned, and supports vector, full-text, and hybrid search. It is not adopted as canonical storage because embeddings already belong in DuckLake with model provenance. LanceDB becomes attractive as a derived ANN index when exact search is too slow or hybrid retrieval becomes a user-facing feature.

### Kafka, Confluent, NATS, or Redis

Streaming and queue systems help when workers and consumers span hosts or need independent replay. They do not replace graph storage, corpus storage, or transactional control state. The starting design uses SQLite jobs and a transactional outbox with versioned event schemas, preserving a clean path to a broker later.

### Iceberg or Delta Lake instead of DuckLake

Iceberg and Delta Lake are stronger when external engines must share tables. DuckLake is simpler for a DuckDB-centered system because catalog metadata lives in SQL and data remains Parquet. If Spark, Trino, or another engine becomes a required reader, table format interoperability becomes the trigger to revisit.

## 14. Migration triggers

Triggers are measured over a rolling 14-day window unless stated otherwise. Meeting a trigger starts a benchmark and migration plan. It does not automatically authorize a rewrite.

| Move | Trigger | What changes | What stays |
| --- | --- | --- | --- |
| Control and catalog to Postgres | More than one host writes control or catalog, or hosted multi-reviewer access is required, or p95 job claim latency exceeds 250 ms from writer contention | `control.sqlite3` and DuckLake catalog move to Postgres | Graph shards, Parquet data, blob keys, IDs |
| Blob store to S3-compatible storage | Blob store exceeds 500 GB, workers run on multiple hosts, or backup window cannot copy local blobs | Blob adapter backend and credentials | Storage keys, hashes, manifest schema |
| Vector index to LanceDB | More than 250,000 active embeddings with exact-search p95 above 500 ms, or more than 1,000,000 active embeddings, or hybrid search becomes user-facing | Derived vector index implementation | Embeddings in DuckLake, model provenance |
| Analytical serving to ClickHouse | Sustained concurrent dashboard queries saturate DuckDB, active corpus exceeds single-host practical limits, or trace ingestion needs continuous high-rate writes | Serving or ingestion layer for selected datasets | Parquet history, IDs, control plane |
| Graph exploration export to LadybugDB or Neo4j | Ad hoc multi-hop traversal is needed weekly and recursive CTE plus rustworkx export is the bottleneck | Derived graph read model | SQLite shard as canonical graph |
| Broker adoption | Workers or consumers span hosts, job lag needs independent consumer replay, or outbox polling becomes measurable load | Event transport and job distribution | Event schemas, outbox, canonical tables |
| Search engine adoption | Corpus code search needs relevance tuning, facets, or public query load beyond FTS5 | Derived search index | Canonical text, symbols, advisories |
| Table format review | External engine must read or write corpus tables directly | DuckLake, Iceberg, or Delta decision | Parquet data files where format allows, IDs, contracts |

## 15. Phased implementation

### Phase 0: Contracts and layout

Tasks:

- Add storage configuration and `WPHARNESS_HOME` layout creation.
- Add ID derivation module with golden tests.
- Add receipt schema and adapter interfaces.
- Add control, shard, and corpus contract schema versions.

Acceptance criteria:

- Fresh home directory can be initialized twice without changing existing data.
- Golden ID tests cover slug normalization, PHP case-insensitivity, path normalization, closures, re-released versions, and finding fingerprints across line movement.
- Every adapter operation returns a receipt or raises a typed error with an error code.

### Phase 1: Control plane and blob store

Tasks:

- Create control SQLite migrations.
- Implement fetcher state, artifacts, observations, jobs, leases, outbox, labels, suppressions, blob manifest, and blob references.
- Implement content-addressed blob put, get, verify, and quarantine.

Acceptance criteria:

- Two workers cannot claim the same job.
- Expired leases can be reclaimed.
- Duplicate artifact content creates one blob and multiple observations.
- Killing a worker during blob write leaves no registered partial blob.
- Label current view reconstructs from label events.

### Phase 2: Graph shard finalization

Tasks:

- Create shard schema and indexes.
- Write manifest, files, symbols, nodes, edges, entry points, sources, sinks, summaries, findings, paths, gates, state accesses, and receipts.
- Implement finalize, checkpoint, hash, compress, blob registration, and rehydration.

Acceptance criteria:

- A completed shard passes integrity and foreign-key checks.
- Rehydrated shard hash matches manifest.
- Rerunning the same artifact with the same config produces the same finding occurrence IDs.
- Graph adjacency loads into rustworkx without reading payload JSON for every edge.

### Phase 3: DuckLake corpus ingest

Tasks:

- Create DuckLake catalog and datasets.
- Define Parquet contracts for each dataset.
- Implement staging batch manifests, validation, single-ingester lock, commit, rejection, and receipts.
- Export control events and shard facts into corpus batches.

Acceptance criteria:

- Invalid batch is rejected without partial commit.
- Recommitting the same batch ID is idempotent.
- Corpus query can join findings, artifacts, advisories, labels, and version diffs.
- Snapshot query reproduces a prior corpus state.
- Small-file count and compaction needs are reported by dataset.

### Phase 4: Search, vectors, and review loop

Tasks:

- Build per-shard FTS5.
- Store embeddings in DuckLake with model provenance.
- Build sqlite-vec derived index for local exact search.
- Connect review queue, label events, suppressions, and training export snapshots.

Acceptance criteria:

- Deleting derived indexes and rebuilding them produces the same query results for a fixed snapshot.
- Embedding rows record model ID, model version, dimensions, entity ID, and text hash.
- Training export can be reproduced as of a DuckLake snapshot and label event cutoff.

### Phase 5: Operations hardening

Tasks:

- Implement coordinated backup and restore test.
- Implement compaction, orphan blob scan, data quality checks, and migration trigger metrics.
- Add benchmark corpus and query suite.

Acceptance criteria:

- Restore test passes on a clean directory.
- Orphan blob scan reports candidates without deleting them.
- Benchmark suite reports ingest rate, job claim latency, shard load time, corpus query latency, exact vector search latency, and small-file counts.
- Migration trigger dashboard shows current values against thresholds.

## 16. Testing strategy

- **Unit tests**: ID derivation, normalization, receipt shape, blob key construction, schema contract validation.
- **Migration tests**: fresh install, upgrade from previous schema, checksum mismatch failure.
- **Concurrency tests**: parallel job claim, lease expiry, separate shard writers, single lake ingester lock.
- **Crash tests**: kill during blob put, shard finalize, batch staging, lake commit, and label append.
- **Idempotency tests**: duplicate fetch, duplicate job creation, duplicate batch commit, duplicate label export.
- **Determinism tests**: same artifact and config produce same occurrence IDs and path hashes.
- **Schema evolution tests**: additive corpus column, new enum value rejection, payload schema version handling.
- **Restore tests**: control, catalog, Parquet, and blobs restored together.
- **Benchmark tests**: synthetic corpus with millions of finding observations and tens of millions of state accesses, plus representative large plugin shards.
- **Security tests**: archive path traversal, symlink escape, decompression limits, secret redaction in traces, sandbox mount boundaries.

## 17. Metrics

| Metric | Why it matters |
| --- | --- |
| Job claim p50, p95, p99 latency | Detects control writer contention |
| `SQLITE_BUSY` count by operation | Shows where short transactions or sharding are failing |
| Lease expiry and reclaim count | Shows worker reliability |
| Shard node and edge count, shard size, finalize duration | Shows graph growth and compression behavior |
| Adjacency load duration | Shows whether rustworkx path remains practical |
| Batch validation failure count by dataset | Shows contract drift |
| Lake ingest rows per second and commit duration | Shows single-ingester headroom |
| Parquet file count and average file size by dataset | Shows small-file and compaction needs |
| Corpus query p95 by named query | Shows DuckDB headroom |
| Exact vector search p95 and active embedding count | Shows LanceDB trigger distance |
| Orphan blob count and bytes | Shows manifest and garbage collection health |
| Label lag from control append to lake commit | Shows feedback loop freshness |
| Backup duration and restore test status | Shows recoverability |

## 18. Risks

| Risk | Mitigation |
| --- | --- |
| DuckLake adoption is still concentrated in the DuckDB ecosystem | Data remains Parquet, catalog remains SQL, export paths are tested |
| sqlite-vec is pre-v1 and exact search only | Embeddings are canonical in DuckLake, sqlite-vec index is disposable |
| Graph node IDs churn when parser or schema changes | Graph schema major version is part of node identity, symbol and span mapping supports migration analysis |
| Finding fingerprints merge distinct issues or split one issue | Pattern fingerprint and finding fingerprint are separate, version diff links changed fingerprints, label feedback measures precision |
| One lake ingester becomes a bottleneck | Workers stage batches in parallel, ingester only validates and commits, trigger metrics measure headroom |
| Many small Parquet files degrade scans | Batch sizing, sorted tables, compaction receipts, file-count metrics |
| Full graph corpus grows faster than extracted facts | Full shards stay in blob storage, DuckLake holds summaries and facts |
| Sensitive source and traces leak through exports or backups | Redaction, restrictive permissions, sandbox boundaries, backup handling policy |
| Control SQLite becomes hosted product database by accident | Migration trigger is explicit, control schema avoids SQLite-only features where practical |

## 19. Open decisions

- Embedding model, dimensions, and which entities get embeddings: findings, snippets, symbols, advisories, or all four.
- Raw trace retention period and whether raw trace Parquet is retained for every dynamic run or only confirmed and disputed findings.
- Backup encryption and off-host backup destination.
- Whether disclosure packets are stored as blobs by default or generated on demand from canonical facts.
- Partition thresholds for `state_accesses` and `request_events` after real volume is measured.
- Whether the dashboard reads DuckLake directly through read-only DuckDB or through generated aggregate tables.
- Hosted review timeline, which determines how soon Postgres migration planning should start.

## 20. Final decision

Adopt the following storage stack:

1. **SQLite control plane** for fetcher state, jobs, leases, labels, suppressions, outbox, blob manifest, and ingest registry.
2. **SQLite graph shard per audit run** for code property graph, local findings, paths, gates, and receipts.
3. **DuckDB plus DuckLake plus Parquet** for corpus facts, version history, advisories, state accesses, labels, and embeddings.
4. **Content-addressed blob storage** for archives, source snapshots, graph shards, raw traces, and exports.
5. **rustworkx plus custom dataflow code** for graph execution.
6. **FTS5 and sqlite-vec only as derived indexes**.

No Postgres, graph database, ClickHouse, LanceDB, broker, or search engine is adopted until a migration trigger in this ADR is met and benchmarked.
