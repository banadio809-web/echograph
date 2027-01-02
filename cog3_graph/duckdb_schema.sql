-- EchoGraph local-first DuckDB schema. SCHEMA_VERSION=1.
-- Authority (attached reference): the LOCAL DuckDB file is the system of record.
-- Workers never open it; immutable Parquet shards are the only write path,
-- applied by ONE merge-daemon process (single-writer rule). Readers open
-- published snapshots READ_ONLY. MotherDuck is attached analytics only.
-- Expand-first migrations: numbered files, add -> backfill -> switch -> drop.

CREATE SCHEMA IF NOT EXISTS meta;
CREATE SCHEMA IF NOT EXISTS corpus;
CREATE SCHEMA IF NOT EXISTS graph;
CREATE SCHEMA IF NOT EXISTS analysis;
CREATE SCHEMA IF NOT EXISTS runtime;
CREATE SCHEMA IF NOT EXISTS intel;
CREATE SCHEMA IF NOT EXISTS feedback;
CREATE SCHEMA IF NOT EXISTS serving;
CREATE SCHEMA IF NOT EXISTS staging;

-- ── meta (partly rebuildable from manifests) ────────────────────────────
CREATE TABLE IF NOT EXISTS meta.batches (
    batch_id VARCHAR PRIMARY KEY, source VARCHAR NOT NULL,
    analyzer_run_key VARCHAR, schema_version BIGINT NOT NULL,
    status VARCHAR NOT NULL DEFAULT 'pending',  -- pending|validated|merged|quarantined|rejected
    manifest_hash VARCHAR NOT NULL, guard_registry_version BIGINT,
    row_counts_json VARCHAR, merged_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS meta.shard_manifest (
    sha256 VARCHAR PRIMARY KEY, table_name VARCHAR NOT NULL,
    path VARCHAR NOT NULL, row_count BIGINT NOT NULL, byte_size BIGINT,
    compaction_state VARCHAR NOT NULL DEFAULT 'inbox',  -- inbox|compacted|superseded
    superseded_by VARCHAR, batch_id VARCHAR, schema_version BIGINT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS meta.guard_bits (
    bit BIGINT PRIMARY KEY, kind VARCHAR NOT NULL UNIQUE,
    strength_class VARCHAR NOT NULL, registry_version BIGINT NOT NULL,
    description VARCHAR
);
CREATE TABLE IF NOT EXISTS meta.pipeline_runs (
    run_id VARCHAR PRIMARY KEY, kind VARCHAR NOT NULL, status VARCHAR NOT NULL,
    started_at TIMESTAMP, finished_at TIMESTAMP, detail VARCHAR
);
CREATE TABLE IF NOT EXISTS meta.analyzer_versions (
    analyzer VARCHAR NOT NULL, version VARCHAR NOT NULL,
    config_hash VARCHAR, PRIMARY KEY (analyzer, version)
);
CREATE TABLE IF NOT EXISTS meta.migrations (
    version BIGINT PRIMARY KEY, name VARCHAR NOT NULL, applied_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
INSERT INTO meta.migrations VALUES (1, 'local_first_core', current_timestamp) ON CONFLICT DO NOTHING;
-- v2 (expand): nullable fingerprint_v2 dual-populated beside the v1 PK;
-- v1 remains the PK/queue key until scores are remapped and proven.
-- (ALTER for existing DBs lives at the end of this file, after the table.)
INSERT INTO meta.migrations VALUES (2, 'fingerprint_v2_dual_write', current_timestamp) ON CONFLICT DO NOTHING;

-- ── corpus (rebuildable from intake + artifacts) ────────────────────────
CREATE TABLE IF NOT EXISTS corpus.plugins (
    plugin_id BIGINT PRIMARY KEY, slug VARCHAR NOT NULL UNIQUE,
    first_seen_at TIMESTAMP, last_seen_at TIMESTAMP, current_stable_version_id BIGINT
);
CREATE TABLE IF NOT EXISTS corpus.plugin_versions (
    version_id BIGINT PRIMARY KEY, plugin_id BIGINT NOT NULL REFERENCES corpus.plugins(plugin_id),
    slug VARCHAR NOT NULL, raw_version VARCHAR NOT NULL, normalized_version VARCHAR,
    release_seq BIGINT NOT NULL, release_time TIMESTAMP, channel VARCHAR NOT NULL DEFAULT 'stable',
    zip_sha256 VARCHAR NOT NULL, source_revision VARCHAR,
    UNIQUE (slug, release_seq)
);
CREATE TABLE IF NOT EXISTS corpus.install_observations (
    slug VARCHAR NOT NULL, observed_at TIMESTAMP NOT NULL, active_installs BIGINT NOT NULL,
    PRIMARY KEY (slug, observed_at)
);
CREATE TABLE IF NOT EXISTS corpus.files (
    version_id BIGINT NOT NULL, path VARCHAR NOT NULL, content_hash VARCHAR NOT NULL,
    language VARCHAR, line_count BIGINT, is_generated BOOLEAN NOT NULL DEFAULT FALSE,
    is_vendored BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY (version_id, path)
);

-- ── graph (rebuildable from shards) ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS graph.nodes (
    node_key VARCHAR PRIMARY KEY,  -- sha256(version|kind|fqname|path|signature)
    version_id BIGINT NOT NULL, kind VARCHAR NOT NULL, fqname VARCHAR NOT NULL,
    file_path VARCHAR NOT NULL, start_line BIGINT, end_line BIGINT,
    signature_hash VARCHAR, visibility VARCHAR, fan_in BIGINT NOT NULL DEFAULT 0,
    fan_out BIGINT NOT NULL DEFAULT 0, is_supernode BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS graph.edges (
    version_id BIGINT NOT NULL, src_node_key VARCHAR NOT NULL, dst_node_key VARCHAR NOT NULL,
    edge_kind VARCHAR NOT NULL, callsite_line BIGINT, callsite_path VARCHAR,
    resolution_confidence DOUBLE NOT NULL DEFAULT 1.0, dispatch_kind VARCHAR NOT NULL DEFAULT 'static',
    PRIMARY KEY (version_id, src_node_key, dst_node_key, edge_kind, callsite_path, callsite_line)
);
CREATE TABLE IF NOT EXISTS graph.entry_points (
    version_id BIGINT NOT NULL, entry_kind VARCHAR NOT NULL, action_name VARCHAR NOT NULL,
    auth_level BIGINT NOT NULL, auth_unknown BOOLEAN NOT NULL DEFAULT FALSE,
    nonce_evidence VARCHAR, capability_evidence VARCHAR, node_key VARCHAR,
    PRIMARY KEY (version_id, entry_kind, action_name)
);
CREATE TABLE IF NOT EXISTS graph.sources_sinks (
    obs_id VARCHAR PRIMARY KEY, version_id BIGINT NOT NULL, node_key VARCHAR,
    occ_kind VARCHAR NOT NULL,  -- source|sink
    sink_kind VARCHAR, source_kind VARCHAR, taint_mask BIGINT NOT NULL DEFAULT 0,
    severity_prior DOUBLE, line BIGINT, file_path VARCHAR
);

-- ── analysis (rebuildable from graph + scoring model) ───────────────────
CREATE TABLE IF NOT EXISTS analysis.frontier (
    frontier_id VARCHAR PRIMARY KEY,  -- sha256(version|entry|sink|auth|guard_mask|weak_mask|depth...)
    version_id BIGINT NOT NULL, plugin_id BIGINT NOT NULL, slug VARCHAR NOT NULL,
    bug_class VARCHAR, entry_node_key VARCHAR NOT NULL, sink_node_key VARCHAR NOT NULL,
    sink_kind VARCHAR NOT NULL, auth_level BIGINT NOT NULL, auth_unknown BOOLEAN NOT NULL DEFAULT FALSE,
    min_depth BIGINT NOT NULL, guard_mask BIGINT NOT NULL DEFAULT 0, weak_guard_mask BIGINT NOT NULL DEFAULT 0,
    sanitizer_rank BIGINT NOT NULL DEFAULT 0,
    truncated_depth BOOLEAN NOT NULL DEFAULT FALSE, truncated_frontier BOOLEAN NOT NULL DEFAULT FALSE,
    pruned_supernode_count BIGINT NOT NULL DEFAULT 0, path_count_capped BIGINT NOT NULL DEFAULT 0,
    witness_path VARCHAR, witness_hash VARCHAR,
    analyzer_version VARCHAR, schema_version BIGINT, guard_registry_version BIGINT
);
CREATE TABLE IF NOT EXISTS analysis.candidates (
    fingerprint VARCHAR PRIMARY KEY, slug VARCHAR NOT NULL, bug_class VARCHAR NOT NULL,
    entry_kind VARCHAR NOT NULL, normalized_action VARCHAR NOT NULL,
    sink_kind VARCHAR NOT NULL, sink_symbol VARCHAR NOT NULL,
    first_release_seq BIGINT, last_release_seq BIGINT,
    current_state VARCHAR NOT NULL DEFAULT 'open', scope_state VARCHAR,
    duplicate_of VARCHAR, fingerprint_v2 VARCHAR,
    created_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS analysis.candidate_versions (
    fingerprint VARCHAR NOT NULL, version_id BIGINT NOT NULL, state VARCHAR NOT NULL,  -- present|fixed|regressed
    evidence_pointer VARCHAR, PRIMARY KEY (fingerprint, version_id, state)
);
CREATE TABLE IF NOT EXISTS analysis.scores (
    fingerprint VARCHAR NOT NULL, model_version VARCHAR NOT NULL,
    p_valid DOUBLE, p_in_scope DOUBLE, payout_prior DOUBLE, duplicate_risk DOUBLE,
    effort_hours DOUBLE, slot_cost DOUBLE, ev_per_slot DOUBLE,
    PRIMARY KEY (fingerprint, model_version)
);

-- ── runtime (rebuildable from lab shards; redacted summaries only) ──────
CREATE TABLE IF NOT EXISTS runtime.lab_runs (
    run_id VARCHAR PRIMARY KEY, version_id BIGINT, started_at TIMESTAMP, redaction_profile VARCHAR
);
CREATE TABLE IF NOT EXISTS runtime.observations (
    run_id VARCHAR NOT NULL, version_id BIGINT, kind VARCHAR NOT NULL, -- hook_firing|route_hit|option_access|outbound_attempt|confirmation
    subject VARCHAR, detail_redacted VARCHAR, observed_at TIMESTAMP,
    PRIMARY KEY (run_id, kind, subject, observed_at)
);

-- ── intel (rebuildable from external feeds; cloud-allowed primary) ──────
CREATE TABLE IF NOT EXISTS intel.advisories (
    external_id VARCHAR PRIMARY KEY, slug VARCHAR NOT NULL, affected_range VARCHAR,
    fixed_version VARCHAR, severity VARCHAR, published_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS intel.scope_snapshots (
    slug VARCHAR NOT NULL, captured_at TIMESTAMP NOT NULL, scope_json VARCHAR,
    PRIMARY KEY (slug, captured_at)
);
CREATE TABLE IF NOT EXISTS intel.payout_priors (
    bug_class VARCHAR NOT NULL, auth_level BIGINT NOT NULL, payout_prior DOUBLE NOT NULL,
    model_version VARCHAR NOT NULL, PRIMARY KEY (bug_class, auth_level, model_version)
);

-- ── feedback (AUTHORITATIVE human data; never rebuildable; export daily) ─
CREATE TABLE IF NOT EXISTS feedback.labels (
    event_id VARCHAR PRIMARY KEY, fingerprint VARCHAR, scope VARCHAR NOT NULL,
    reason_code VARCHAR NOT NULL, labeler VARCHAR NOT NULL,
    supersedes_event_id VARCHAR, created_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS feedback.submissions (
    submission_id VARCHAR PRIMARY KEY, fingerprint VARCHAR NOT NULL,
    state VARCHAR NOT NULL, duplicate_of VARCHAR, bounty_amount DOUBLE,
    submitted_at TIMESTAMP, resolved_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS feedback.outcomes (
    submission_id VARCHAR PRIMARY KEY, verdict VARCHAR NOT NULL,
    rejection_reason VARCHAR, bounty_amount DOUBLE, recorded_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS feedback.triage_events (
    event_id VARCHAR PRIMARY KEY, fingerprint VARCHAR NOT NULL, event_kind VARCHAR NOT NULL,
    actor VARCHAR NOT NULL, note VARCHAR, created_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);

-- ── serving (derived; strip/flag untrusted text by default) ─────────────
CREATE TABLE IF NOT EXISTS serving.candidate_queue (
    fingerprint VARCHAR PRIMARY KEY, slug VARCHAR NOT NULL, bug_class VARCHAR NOT NULL,
    entry_kind VARCHAR NOT NULL, auth_level BIGINT, guard_mask BIGINT, weak_guard_mask BIGINT,
    active_installs BIGINT, installs_observed_at TIMESTAMP,
    ev_per_slot DOUBLE, model_version VARCHAR, queue_state VARCHAR NOT NULL DEFAULT 'open',
    derived_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
-- Expand-first for pre-existing DBs created before the fingerprint_v2
-- column existed (CREATE TABLE IF NOT EXISTS above already carries it
-- for fresh DBs): idempotent add + backfill marker. v1 stays the PK.
ALTER TABLE analysis.candidates ADD COLUMN IF NOT EXISTS fingerprint_v2 VARCHAR;

CREATE TABLE IF NOT EXISTS serving.plugin_current (
    slug VARCHAR PRIMARY KEY, current_version_id BIGINT, release_seq BIGINT,
    latest_installs BIGINT, installs_observed_at TIMESTAMP, derived_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);
CREATE TABLE IF NOT EXISTS serving.corpus_stats (
    stat_date DATE PRIMARY KEY, sink_prevalence VARCHAR, guard_stats VARCHAR,
    install_band_counts VARCHAR, computed_at TIMESTAMP NOT NULL DEFAULT current_timestamp
);

-- ── staging / quarantine / replication (operational) ────────────────────
CREATE TABLE IF NOT EXISTS staging.quarantine (
    batch_id VARCHAR NOT NULL, plugin_slug VARCHAR, reason VARCHAR NOT NULL,
    detail VARCHAR, quarantined_at TIMESTAMP NOT NULL DEFAULT current_timestamp,
    PRIMARY KEY (batch_id, plugin_slug, reason)
);
CREATE TABLE IF NOT EXISTS staging.replication_state (
    table_name VARCHAR PRIMARY KEY, watermark_batch VARCHAR, row_count BIGINT,
    checksum VARCHAR, replicated_at TIMESTAMP
);
CREATE TABLE IF NOT EXISTS staging.tombstones (
    table_name VARCHAR NOT NULL, natural_key VARCHAR NOT NULL, removed_batch VARCHAR,
    PRIMARY KEY (table_name, natural_key)
);
