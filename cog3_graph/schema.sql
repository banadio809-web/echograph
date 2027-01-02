PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS plugins (
  slug        TEXT PRIMARY KEY,
  version     TEXT NOT NULL,
  zip_sha256  TEXT NOT NULL,
  indexed_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS index_metadata (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  path          TEXT NOT NULL UNIQUE,
  content_hash  TEXT NOT NULL,
  ast_hash      TEXT NOT NULL,
  stable_id     BLOB UNIQUE,
  artifact_id   BLOB
);

CREATE TABLE IF NOT EXISTS symbols (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id     INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  fqname      TEXT NOT NULL,
  type        TEXT NOT NULL CHECK (type IN (
                'class','trait','interface','method','function','closure'
              )),
  role_tag    TEXT NOT NULL DEFAULT 'none' CHECK (role_tag IN (
                'guard','sanitizer','sink','helper','none'
              )),
  start_line  INTEGER NOT NULL,
  end_line    INTEGER NOT NULL,
  ast_hash    TEXT NOT NULL,
  confidence  REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
  stable_id   BLOB UNIQUE,
  artifact_id BLOB,
  UNIQUE (file_id, fqname, start_line)
);

CREATE TABLE IF NOT EXISTS entry_points (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  hook_type           TEXT NOT NULL CHECK (hook_type IN (
                        'ajax','ajax_nopriv','rest','shortcode','admin_post',
                        'admin_init','init','template_redirect','block'
                      )),
  hook_name           TEXT NOT NULL,
  callback_symbol_id  INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
  auth_context        TEXT NOT NULL,
  permission_callback TEXT,
  source_hash         TEXT NOT NULL,
  stable_id           BLOB UNIQUE,
  artifact_id         BLOB,
  UNIQUE (hook_type, hook_name, callback_symbol_id, source_hash)
);

CREATE TABLE IF NOT EXISTS call_edges (
  caller_symbol_id       INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  callee_symbol_id       INTEGER REFERENCES symbols(id) ON DELETE SET NULL,
  callsite_line          INTEGER NOT NULL,
  is_dynamic_unresolved  INTEGER NOT NULL DEFAULT 0 CHECK (is_dynamic_unresolved IN (0, 1)),
  UNIQUE (caller_symbol_id, callee_symbol_id, callsite_line, is_dynamic_unresolved)
);

CREATE TABLE IF NOT EXISTS include_edges (
  id                     INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id                INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  line                   INTEGER NOT NULL,
  operation              TEXT NOT NULL CHECK (operation IN (
                           'include','include_once','require','require_once','include_unknown'
                         )),
  target_path            TEXT NOT NULL DEFAULT '',
  raw_expression         TEXT NOT NULL,
  resolution_status      TEXT NOT NULL CHECK (resolution_status IN (
                           'resolved_plugin_relative','constant_relative_base_unknown',
                           'unsafe_or_out_of_root','dynamic_unresolved','resolved_target_missing'
                         )),
  is_dynamic_unresolved  INTEGER NOT NULL DEFAULT 1 CHECK (is_dynamic_unresolved IN (0,1)),
  source_hash            TEXT NOT NULL,
  UNIQUE (file_id, line, operation, source_hash)
);

CREATE TABLE IF NOT EXISTS data_flow_edges (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  symbol_id         INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  target_var        TEXT NOT NULL,
  source_expr       TEXT NOT NULL,
  line              INTEGER NOT NULL,
  is_sanitized      INTEGER NOT NULL DEFAULT 0 CHECK (is_sanitized IN (0, 1)),
  sanitizer_fqname  TEXT
);

CREATE TABLE IF NOT EXISTS semantic_facts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id       INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  symbol_id     INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  fact_type     TEXT NOT NULL,
  subject       TEXT NOT NULL,
  object        TEXT NOT NULL DEFAULT '',
  line          INTEGER NOT NULL,
  source_hash   TEXT NOT NULL,
  confidence    REAL NOT NULL DEFAULT 0.8 CHECK (confidence >= 0.0 AND confidence <= 1.0),
  evidence_json TEXT NOT NULL,
  UNIQUE (file_id, symbol_id, fact_type, subject, object, line, source_hash)
);

CREATE TABLE IF NOT EXISTS candidate_paths (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  entry_id        INTEGER NOT NULL REFERENCES entry_points(id) ON DELETE CASCADE,
  sink_symbol_id  INTEGER NOT NULL REFERENCES symbols(id) ON DELETE CASCADE,
  vuln_class      TEXT NOT NULL,
  taint_var       TEXT NOT NULL,
  path_json       TEXT NOT NULL,
  status          TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN (
                    'OPEN','KILLED_GATE','DISPROVED','SURVIVOR'
                  ))
);

CREATE TABLE IF NOT EXISTS receipts (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  path_id        INTEGER NOT NULL REFERENCES candidate_paths(id) ON DELETE CASCADE,
  gate_id        TEXT NOT NULL,
  verdict        TEXT NOT NULL,
  evidence_hash  TEXT NOT NULL,
  prev_hash      TEXT NOT NULL,
  reason         TEXT NOT NULL,
  created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_runs (
  run_id             TEXT PRIMARY KEY,
  artifact_id        BLOB NOT NULL,
  artifact_sha256    TEXT NOT NULL,
  artifact_size_bytes INTEGER NOT NULL,
  slug               TEXT NOT NULL,
  version            TEXT NOT NULL,
  status             TEXT NOT NULL,
  created_at         TEXT NOT NULL,
  manifest_json      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_provenance (
  entity_type  TEXT NOT NULL,
  entity_id    BLOB NOT NULL,
  run_id       TEXT NOT NULL,
  artifact_id  BLOB NOT NULL,
  source_hash  TEXT NOT NULL,
  source_path  TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (entity_type, entity_id),
  FOREIGN KEY (run_id) REFERENCES graph_runs(run_id)
);

CREATE TABLE IF NOT EXISTS finding_occurrences (
  occurrence_id      BLOB PRIMARY KEY,
  finding_fingerprint BLOB NOT NULL,
  run_id             TEXT NOT NULL,
  candidate_id       TEXT NOT NULL,
  slug               TEXT NOT NULL,
  version            TEXT NOT NULL,
  vuln_class         TEXT NOT NULL,
  source_node        TEXT NOT NULL,
  sink_node          TEXT NOT NULL,
  file_path          TEXT NOT NULL,
  line               INTEGER NOT NULL,
  status             TEXT NOT NULL,
  evidence_json      TEXT NOT NULL,
  UNIQUE (run_id, candidate_id),
  FOREIGN KEY (run_id) REFERENCES graph_runs(run_id)
);

CREATE TABLE IF NOT EXISTS gate_decisions (
  decision_id    BLOB PRIMARY KEY,
  occurrence_id  BLOB NOT NULL,
  candidate_id   TEXT NOT NULL,
  gate_id        TEXT NOT NULL,
  verdict        TEXT NOT NULL,
  reason_code    TEXT NOT NULL,
  evidence_hash  TEXT NOT NULL,
  prev_hash      TEXT NOT NULL,
  receipt_hash   TEXT NOT NULL,
  evidence_json  TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  FOREIGN KEY (occurrence_id) REFERENCES finding_occurrences(occurrence_id)
);

CREATE TABLE IF NOT EXISTS state_accesses (
  access_id      BLOB PRIMARY KEY,
  occurrence_id  BLOB NOT NULL,
  path_id        TEXT NOT NULL,
  file_path      TEXT NOT NULL,
  line           INTEGER NOT NULL,
  access_type    TEXT NOT NULL,
  source_hash    TEXT NOT NULL,
  evidence_json  TEXT NOT NULL,
  FOREIGN KEY (occurrence_id) REFERENCES finding_occurrences(occurrence_id)
);

CREATE TABLE IF NOT EXISTS audit_receipts (
  receipt_id     BLOB PRIMARY KEY,
  producer       TEXT NOT NULL,
  local_id       TEXT NOT NULL,
  run_id         TEXT NOT NULL,
  occurrence_id  BLOB,
  prev_hash      TEXT NOT NULL,
  receipt_hash   TEXT NOT NULL,
  payload_json   TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  UNIQUE (producer, local_id, run_id),
  FOREIGN KEY (run_id) REFERENCES graph_runs(run_id),
  FOREIGN KEY (occurrence_id) REFERENCES finding_occurrences(occurrence_id)
);

CREATE TABLE IF NOT EXISTS db_option_meta_bridge (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  store_kind     TEXT NOT NULL CHECK (store_kind IN (
                   'option','user_meta','post_meta','transient','site_option'
                 )),
  key_pattern    TEXT NOT NULL,
  writer_node    TEXT NOT NULL,
  writer_file    TEXT NOT NULL,
  writer_line    INTEGER NOT NULL,
  reader_node    TEXT NOT NULL,
  reader_file    TEXT NOT NULL,
  reader_line    INTEGER NOT NULL,
  source_hash    TEXT NOT NULL,
  UNIQUE (store_kind, key_pattern, writer_node, reader_node, source_hash)
);

CREATE VIRTUAL TABLE IF NOT EXISTS graph_fts USING fts5(
  entity_id UNINDEXED,
  entity_type UNINDEXED,
  content,
  tokenize='unicode61'
);

CREATE INDEX IF NOT EXISTS idx_symbols_fqname      ON symbols(fqname);
CREATE INDEX IF NOT EXISTS idx_symbols_role        ON symbols(role_tag);
CREATE INDEX IF NOT EXISTS idx_entry_hook_type     ON entry_points(hook_type);
CREATE INDEX IF NOT EXISTS idx_edges_caller        ON call_edges(caller_symbol_id);
CREATE INDEX IF NOT EXISTS idx_edges_callee        ON call_edges(callee_symbol_id);
CREATE INDEX IF NOT EXISTS idx_edges_unresolved    ON call_edges(is_dynamic_unresolved)
  WHERE is_dynamic_unresolved = 1;
CREATE INDEX IF NOT EXISTS idx_include_file       ON include_edges(file_id);
CREATE INDEX IF NOT EXISTS idx_include_target     ON include_edges(target_path)
  WHERE resolution_status = 'resolved_plugin_relative';
CREATE INDEX IF NOT EXISTS idx_df_symbol            ON data_flow_edges(symbol_id);
CREATE INDEX IF NOT EXISTS idx_semantic_fact_symbol ON semantic_facts(symbol_id);
CREATE INDEX IF NOT EXISTS idx_semantic_fact_type   ON semantic_facts(fact_type);
CREATE INDEX IF NOT EXISTS idx_paths_status        ON candidate_paths(status);
CREATE INDEX IF NOT EXISTS idx_receipts_path       ON receipts(path_id);
CREATE INDEX IF NOT EXISTS idx_graph_provenance_run ON graph_provenance(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_status      ON finding_occurrences(status);
CREATE INDEX IF NOT EXISTS idx_gate_occurrence      ON gate_decisions(occurrence_id);
CREATE INDEX IF NOT EXISTS idx_state_occurrence     ON state_accesses(occurrence_id);
CREATE INDEX IF NOT EXISTS idx_audit_receipt_run    ON audit_receipts(run_id, producer);
