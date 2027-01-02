-- Corpus work-queue lease columns + introduced/fixed version ranges (gap 1).
ALTER TABLE eg_work_item ADD COLUMN lease_owner TEXT;
ALTER TABLE eg_work_item ADD COLUMN lease_expires_at TEXT;
ALTER TABLE eg_work_item ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE eg_work_item ADD COLUMN last_error TEXT;
ALTER TABLE eg_work_item ADD COLUMN completed_at TEXT;
ALTER TABLE eg_work_item ADD COLUMN result_ref TEXT;
CREATE INDEX IF NOT EXISTS idx_eg_work_lease ON eg_work_item(status, lease_expires_at);

CREATE TABLE IF NOT EXISTS eg_version_range (
  range_id TEXT PRIMARY KEY,
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  normalized_slug TEXT NOT NULL,
  introduced TEXT,
  fixed_in TEXT,
  source_ref TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (plugin_id, introduced, fixed_in)
);
CREATE INDEX IF NOT EXISTS idx_eg_version_range_slug ON eg_version_range(normalized_slug);
