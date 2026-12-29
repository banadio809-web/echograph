CREATE TABLE IF NOT EXISTS eg_variant_lead (
  variant_id TEXT PRIMARY KEY,
  source_occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  source_version_id TEXT NOT NULL
    REFERENCES eg_source_version(source_version_id),
  target_plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  target_plugin_version TEXT NOT NULL,
  variant_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'candidate',
  review_reason TEXT,
  reviewed_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_variant_source
  ON eg_variant_lead(source_occurrence_id, status);
CREATE INDEX IF NOT EXISTS idx_eg_variant_target
  ON eg_variant_lead(target_plugin_id, target_plugin_version, status);