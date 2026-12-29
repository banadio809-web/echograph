CREATE TABLE IF NOT EXISTS eg_review_queue (
  root_cause_id TEXT PRIMARY KEY REFERENCES eg_root_cause(root_cause_id),
  state TEXT NOT NULL DEFAULT 'pending',
  assignee TEXT,
  snooze_until TEXT,
  reason TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS eg_review_action (
  action_id TEXT PRIMARY KEY,
  root_cause_id TEXT NOT NULL REFERENCES eg_root_cause(root_cause_id),
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  reason TEXT NOT NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_review_action_root
  ON eg_review_action(root_cause_id, created_at);

CREATE TABLE IF NOT EXISTS eg_root_cause_link (
  link_id TEXT PRIMARY KEY,
  left_root_cause_id TEXT NOT NULL
    REFERENCES eg_root_cause(root_cause_id),
  right_root_cause_id TEXT NOT NULL
    REFERENCES eg_root_cause(root_cause_id),
  relation TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  evidence_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE (left_root_cause_id, right_root_cause_id, relation)
);

CREATE TABLE IF NOT EXISTS eg_duplicate_signal (
  signal_id TEXT PRIMARY KEY,
  occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  signal_type TEXT NOT NULL,
  external_ref TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'unreviewed',
  evidence_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE (occurrence_id, signal_type, external_ref)
);
CREATE INDEX IF NOT EXISTS idx_eg_duplicate_external
  ON eg_duplicate_signal(signal_type, external_ref);

CREATE TABLE IF NOT EXISTS eg_queue_score (
  score_id TEXT PRIMARY KEY,
  occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  model_version TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  score REAL,
  record_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (occurrence_id, model_version, input_hash)
);

CREATE TABLE IF NOT EXISTS eg_program_decision (
  decision_id TEXT PRIMARY KEY,
  occurrence_id TEXT NOT NULL
    REFERENCES eg_candidate_occurrence(occurrence_id),
  source_version_id TEXT NOT NULL
    REFERENCES eg_source_version(source_version_id),
  policy_version TEXT NOT NULL,
  route TEXT NOT NULL,
  decision_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_eg_program_decision_occurrence
  ON eg_program_decision(occurrence_id, created_at);

CREATE TABLE IF NOT EXISTS eg_report_selection (
  selection_id TEXT PRIMARY KEY,
  root_cause_id TEXT NOT NULL REFERENCES eg_root_cause(root_cause_id),
  plugin_id TEXT NOT NULL REFERENCES eg_plugin(plugin_id),
  selection TEXT NOT NULL CHECK (
    selection IN ('selected', 'hold', 'not_selected')),
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (root_cause_id, plugin_id)
);