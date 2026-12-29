-- Canonical cross-run identity and lineage tables. Existing subsystem
-- artifacts remain authoritative inputs and are not rewritten in place.
CREATE TABLE IF NOT EXISTS eg_plugin (
  plugin_id TEXT PRIMARY KEY,
  normalized_slug TEXT NOT NULL UNIQUE,
  display_slug TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eg_source_version (
  source_version_id TEXT PRIMARY KEY,
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  version TEXT NOT NULL,
  source_sha256 TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  fetch_status TEXT NOT NULL,
  archive_filename TEXT,
  is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE (plugin_id, version, source_sha256)
);
CREATE INDEX IF NOT EXISTS idx_eg_source_plugin_current
  ON eg_source_version(plugin_id, is_current);

CREATE TABLE IF NOT EXISTS eg_candidate_occurrence (
  occurrence_id TEXT PRIMARY KEY,
  source_version_id TEXT NOT NULL
    REFERENCES eg_source_version(source_version_id),
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  hypothesis_id TEXT,
  candidate_key TEXT NOT NULL,
  root_cause_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'candidate',
  candidate_json TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (source_version_id, candidate_key)
);
CREATE INDEX IF NOT EXISTS idx_eg_occurrence_plugin_status
  ON eg_candidate_occurrence(plugin_id, status);
CREATE INDEX IF NOT EXISTS idx_eg_occurrence_root_cause
  ON eg_candidate_occurrence(root_cause_id);

CREATE TABLE IF NOT EXISTS eg_root_cause (
  root_cause_id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'unreviewed',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eg_obligation_identity (
  obligation_id TEXT PRIMARY KEY,
  occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  code TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  evidence_ref TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (occurrence_id, code)
);

CREATE TABLE IF NOT EXISTS eg_evidence (
  evidence_id TEXT PRIMARY KEY,
  occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  evidence_ref TEXT NOT NULL,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE (occurrence_id, evidence_ref)
);

CREATE TABLE IF NOT EXISTS eg_report (
  report_id TEXT PRIMARY KEY,
  root_cause_id TEXT NOT NULL REFERENCES eg_root_cause(root_cause_id),
  external_report_key TEXT,
  status TEXT NOT NULL DEFAULT 'draft',
  report_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (root_cause_id, external_report_key)
);

CREATE TABLE IF NOT EXISTS eg_lifecycle_event (
  event_id TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_lifecycle_entity
  ON eg_lifecycle_event(entity_type, entity_id, created_at);

CREATE TABLE IF NOT EXISTS eg_work_item (
  work_id TEXT PRIMARY KEY,
  work_key TEXT NOT NULL UNIQUE,
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  source_version_id TEXT NOT NULL
    REFERENCES eg_source_version(source_version_id),
  work_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_work_queue
  ON eg_work_item(status, work_type, created_at);

CREATE TABLE IF NOT EXISTS eg_corpus_fetch (
  fetch_id TEXT PRIMARY KEY,
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  source_version_id TEXT REFERENCES eg_source_version(source_version_id),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  fetch_status TEXT NOT NULL,
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_fetch_plugin
  ON eg_corpus_fetch(plugin_id, created_at);