# EchoGraph reconciliation against wp-audit-harness-v2-integrated

Baseline: 778 files, pre-EchoGraph. No echograph code exists yet.
Most of the 778 are vendored nikic/php-parser, duplicated under
cog3_graph/php_bridge/vendor/ and php_worker/vendor/. Real project
code is roughly 174 files.

## What already exists that EchoGraph must reuse, not rebuild

| EchoGraph component | Existing module | Implication |
|---|---|---|
| Static graph | cog3_graph/ indexer.py, cpg_analyzer.py, db.py, schema.sql, php_bridge/parse_plugin.php | Hypothesis compiler reads cog3 graph output |
| Slicing | php_worker/worker.php, src/Slicing/BackwardSlicer.php | Static path evidence comes from here |
| Candidate generation | cog4_gates/ gates.py, engines/ builtin, cpg, opengrep, phpstan, psalm, php_worker | Hypotheses compile from gate findings, not a new scanner |
| Agent triage | cog5_agent/ primitives.py, reachability.py, real_adapter.py, contracts.py | Hypothesis ranking and label intake hook in here |
| Export | cog6_export/ packets.py, lab_pack.py, sarif_export.py | Witness bundles feed packets and lab packs |
| Sandbox | runtime_lab/ runner.py, compose.yaml, php.ini, mu-plugin/auditor-tracer.php | Phase 2 extends this, not greenfield |
| Receipts | cog3_graph/bridge/receipts.py, cog4_gates/gate_receipt.schema.json, wp_audit_harness/receipts_migration.py | EG-005 is conformance to existing receipts, not a fourth system |
| Storage | docs/adr/ADR-0001-storage-architecture.md, wp_audit_harness/storage_adr.py, cog3_graph/db.py | EG-002 eg_ tables must follow the ADR |
| Orchestration | wp_audit_harness/pipeline.py, stage_api.py, registry.py | EchoGraph registers as a stage, order decided there |
| Policies and schemas | policies/, schema/ top level | policies/echograph/ and schema/echograph/ fit as planned |
| Tests | tests/test_cog*.py pattern | tests/test_echograph_phase0.py fits as planned |

## Corrections to the first Phase 0 pack

1. php-bridge/echograph-agent/ was wrong. There is no php-bridge/
   folder. Moved to runtime_lab/echograph-agent/.
2. receipts.py is provisional. Before EG-005 is called done, diff it
   against cog3 bridge receipt.schema.json and cog4
   gate_receipt.schema.json and keep one receipt shape.
3. store.py migrations are provisional. Before EG-002 is called
   done, check ADR-0001 for where eg_ tables live and whether
   corpus analytics go to DuckDB as the ADR likely states.
4. wp_audit_harness/echograph/ stays for now as the library home.
   Whether it becomes a cog7 package depends on stage_api.py and
   registry.py conventions, which need reading first.

## Files to read before Phase 1

- docs/adr/ADR-0001-storage-architecture.md
- IMPLEMENTATION_MATRIX.md and PROJECT_OVERVIEW.md
- wp_audit_harness/stage_api.py and registry.py
- cog3_graph/schema.sql and cog4_gates/models.py
- cog3_graph/bridge/receipt.schema.json
- cog4_gates/gate_receipt.schema.json
- runtime_lab/README.md, runner.py, mu-plugin/auditor-tracer.php
- cog5_agent/contracts.py and cog6_export/lab_pack.py
- pyproject.toml for package registration

## Hygiene notes, not blockers

- .idea/ and wp_audit_harness.egg-info/ are in the zip.
- wp_audit_out/cog3/code_graph.db is in the zip.
- nikic/php-parser is vendored twice. One copy could go, but only
  after checking why php_worker and cog3 each pin their own.
