-- EchoGraph Phase 0 tables (EG-002). SQLite is per-plugin source of truth.
CREATE TABLE IF NOT EXISTS eg_hypothesis (
  hypothesis_id TEXT PRIMARY KEY,
  plugin_slug TEXT NOT NULL,
  plugin_version TEXT NOT NULL,
  source_sha256 TEXT NOT NULL,
  class TEXT NOT NULL,
  entrypoint_kind TEXT NOT NULL,
  entrypoint_id TEXT NOT NULL,
  source_path TEXT NOT NULL,
  actor TEXT NOT NULL,
  sink_kind TEXT NOT NULL,
  sink_site TEXT NOT NULL,
  context TEXT NOT NULL,
  guard_expectation TEXT NOT NULL,
  state TEXT NOT NULL,
  log_odds REAL NOT NULL DEFAULT 0,
  prior_json TEXT NOT NULL DEFAULT '{}',
  static_path_json TEXT NOT NULL DEFAULT '[]',
  storage_chain_json TEXT NOT NULL DEFAULT '[]',
  genome_constraints_json TEXT NOT NULL DEFAULT '{}',
  manifest_json TEXT NOT NULL DEFAULT '{}',
  canonical_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_hyp_plugin_state ON eg_hypothesis(plugin_slug, state);
CREATE INDEX IF NOT EXISTS idx_eg_hyp_class_actor ON eg_hypothesis(class, actor);

CREATE TABLE IF NOT EXISTS eg_obligation (
  hypothesis_id TEXT NOT NULL,
  obligation_id TEXT NOT NULL,
  status TEXT NOT NULL,
  evidence_ref TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (hypothesis_id, obligation_id)
);

CREATE TABLE IF NOT EXISTS eg_execution (
  execution_id TEXT PRIMARY KEY,
  hypothesis_id TEXT NOT NULL,
  genome_id TEXT NOT NULL,
  profile TEXT NOT NULL,
  guard_mode TEXT NOT NULL DEFAULT 'enforced',
  seed INTEGER NOT NULL,
  status TEXT NOT NULL,
  fitness REAL,
  obligations_json TEXT NOT NULL DEFAULT '{}',
  event_artifact TEXT,
  duration_ms INTEGER,
  reset_ms INTEGER,
  receipt_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_exec_hyp ON eg_execution(hypothesis_id, status);

CREATE TABLE IF NOT EXISTS eg_sink_event (
  event_id TEXT PRIMARY KEY,
  execution_id TEXT NOT NULL,
  step INTEGER NOT NULL,
  target TEXT NOT NULL,
  site TEXT,
  actor TEXT NOT NULL,
  echo_matches_json TEXT NOT NULL DEFAULT '[]',
  args_hash TEXT NOT NULL,
  oracle_status TEXT,
  oracle_diff_ref TEXT
);
CREATE INDEX IF NOT EXISTS idx_eg_sink_exec ON eg_sink_event(execution_id);

CREATE TABLE IF NOT EXISTS eg_ledger_entry (
  ledger_id TEXT PRIMARY KEY,
  hypothesis_id TEXT NOT NULL,
  container TEXT NOT NULL,
  container_key TEXT NOT NULL,
  writer_actor TEXT NOT NULL,
  echo_token TEXT,
  fingerprint TEXT NOT NULL,
  normalized_fingerprint TEXT NOT NULL,
  execution_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_ledger_container ON eg_ledger_entry(container, container_key);
CREATE INDEX IF NOT EXISTS idx_eg_ledger_fp ON eg_ledger_entry(fingerprint);

CREATE TABLE IF NOT EXISTS eg_witness (
  witness_id TEXT PRIMARY KEY,
  hypothesis_id TEXT NOT NULL,
  classification TEXT NOT NULL,
  genome_json TEXT NOT NULL,
  differentials_json TEXT NOT NULL DEFAULT '[]',
  oracle_json TEXT NOT NULL DEFAULT '{}',
  replay_status TEXT NOT NULL DEFAULT 'pending',
  bundle_artifact TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eg_edge_observation (
  edge_id TEXT NOT NULL,
  plugin_slug TEXT NOT NULL,
  plugin_version TEXT NOT NULL,
  alpha REAL NOT NULL DEFAULT 1,
  beta REAL NOT NULL DEFAULT 1,
  last_execution_id TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (edge_id, plugin_slug, plugin_version)
);

CREATE TABLE IF NOT EXISTS eg_sanitizer_model (
  sanitizer_id TEXT NOT NULL,
  context TEXT NOT NULL,
  scope TEXT NOT NULL,
  neutralized_count INTEGER NOT NULL DEFAULT 0,
  fired_count INTEGER NOT NULL DEFAULT 0,
  confidence REAL NOT NULL DEFAULT 0,
  policy_version TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (sanitizer_id, context, scope)
);

CREATE TABLE IF NOT EXISTS eg_adapter_receipt (
  receipt_id TEXT PRIMARY KEY,
  adapter TEXT NOT NULL,
  adapter_version TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  artifacts_json TEXT NOT NULL DEFAULT '[]',
  errors_json TEXT NOT NULL DEFAULT '[]',
  evidence_refs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
