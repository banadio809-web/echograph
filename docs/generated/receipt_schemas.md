# Receipt Schemas (Generated)

DO NOT EDIT — generated from `schema/*.schema.json` and `cog4_gates/gate_receipt.schema.json`.

## wp-audit-harness run manifest (`audit_run.schema`)

Required fields (14):

- `schema_version`
- `run_id`
- `created_at`
- `updated_at`
- `status`
- `plugin`
- `stages`
- `artifacts`
- `versions`
- `cache_provenance`
- `coverage`
- `warnings`
- `receipt_chain`
- `execution`

All properties (14):

- `schema_version`
- `run_id`
- `created_at`
- `updated_at`
- `status`
- `plugin`
- `stages`
- `artifacts`
- `versions`
- `cache_provenance`
- `coverage`
- `warnings`
- `receipt_chain`
- `execution`

## Cog 4 Gate Closure Evidence (`cog4_gate_receipt`)

Required fields (7):

- `record_type`
- `schema_version`
- `decision`
- `candidate`
- `gate`
- `cited_locations`
- `proof`

All properties (7):

- `record_type`
- `schema_version`
- `decision`
- `candidate`
- `gate`
- `cited_locations`
- `proof`

## Cog 2 Stage 0 Eligibility Decision (`eligibility_decision.schema`)

Required fields (10):

- `schema_version`
- `phase`
- `decision`
- `eligible_classes`
- `max_attacker_role`
- `role_mask`
- `install_risk_flag`
- `policy_version`
- `mvdp_status`
- `reasons`

All properties (10):

- `schema_version`
- `phase`
- `decision`
- `eligible_classes`
- `max_attacker_role`
- `role_mask`
- `install_risk_flag`
- `policy_version`
- `mvdp_status`
- `reasons`

## Offline OSV advisory snapshot (`osv_snapshot.schema`)

Required fields (4):

- `schema_version`
- `fetched_at`
- `content_sha256`
- `entries`

All properties (4):

- `schema_version`
- `fetched_at`
- `content_sha256`
- `entries`

## Policy manifest (registry of policy files, schemas, and loaders) (`policy_manifest.schema`)

Required fields (2):

- `schema_version`
- `policies`

All properties (2):

- `schema_version`
- `policies`

## wp-audit-harness unified run receipt (`run_receipt.schema`)

Required fields (20):

- `schema_version`
- `run_id`
- `target`
- `started_at`
- `finished_at`
- `status`
- `policy`
- `parser`
- `degraded`
- `degraded_reasons`
- `stages`
- `candidate_counts`
- `cog4`
- `cog5`
- `cog6`
- `warnings`
- `partial_failures`
- `unresolved`
- `receipt_chain`
- `stage_chain`

All properties (23):

- `schema_version`
- `run_id`
- `launcher`
- `target`
- `started_at`
- `finished_at`
- `status`
- `stop_after`
- `offline`
- `policy`
- `parser`
- `degraded`
- `degraded_reasons`
- `stages`
- `candidate_counts`
- `cog4`
- `cog5`
- `cog6`
- `warnings`
- `partial_failures`
- `unresolved`
- `receipt_chain`
- `stage_chain`

## Cog 1 Workspace Manifest (`workspace_manifest.schema`)

Required fields (14):

- `schema_version`
- `slug`
- `version`
- `zip_sha256`
- `main_plugin_file`
- `plugin_name`
- `active_installs_live`
- `last_updated`
- `wp_org_listed`
- `workspace_path`
- `included_php_files`
- `excluded_paths`
- `vendor_hashes`
- `warnings`

All properties (15):

- `schema_version`
- `slug`
- `version`
- `zip_sha256`
- `main_plugin_file`
- `plugin_name`
- `active_installs_live`
- `last_updated`
- `wp_org_listed`
- `workspace_path`
- `included_php_files`
- `excluded_paths`
- `vendor_hashes`
- `warnings`
- `latest_version_check`

