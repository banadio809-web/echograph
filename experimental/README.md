# experimental/ — wire-or-quarantine registry (2026-12-29)

Nothing in this repo under these names is deleted. Files stay in place
(imports and tests remain valid); this directory is the ledger, not a move.
A module is **WIRED** only if pipeline code calls it on the live path and
its output can affect a decision (kill, keep, or a named evidence artifact
read downstream). "Imported by a test" does not count as wired.

| Module | Verdict | Live path / intended stage |
|---|---|---|
| cog4_gates/taint_map.py | **WIRED (evidence)** | detector_runtime._taint_map -> cog4/taint_map.jsonl -> evidence_merge. Never kills (module 'killed' downgraded to unknown). |
| cog4_gates/escaping_state.py | **WIRED (evidence)** | detector_runtime._escaping_state -> cog4/escaping_state.jsonl. Never kills. |
| cog4_gates/template_engine.py | **WIRED (evidence)** | detector_runtime._template_engine -> cog4/template_engine.jsonl. Never kills (double-escape is a quality signal). |
| cog4_gates/ssrf_gate.py | **WIRED (evidence)** | detector_runtime._ssrf_gate -> cog4/ssrf_gate.jsonl. Module 'killed' downgraded to unknown: wp_safe_remote_* without allowlist still follows redirects; line-local 'fixed URL' cannot prove safety. |
| cog4_gates/privilege_crossing.py | **QUARANTINED** | Needs workspace-wide writer->reader pairing with actor ranks; detector_runtime is candidate-local and cannot supply both ends honestly. Revisit when Cog3 state_flow emits actor-tagged writes/reads (see below). |
| cog4_gates/guard_prover/ | **WIRED (kill path)** | cog4_gates/pipeline.run_cog4_pipeline attaches metadata["guard_proof"] *before* evaluate_all_gates (flag WP_AUDIT_GUARD_DOMINANCE_PROVER, fingerprint-gated). G2/G3 _guard_prover_kill now reachable. evidence_wiring post-hoc proofs remain as artifacts. |
| cog4_gates/dominator_guard.py | **DOES NOT EXIST** | Removed earlier; guard dominance is guard_prover's job (tests/test_taint_dominator.py says so). Nothing to wire or quarantine. |
| cog4_gates/nonce_exposure.py, mass_assignment.py, sql_context.py, value_domain.py, file_model.py | **WIRED (evidence)** | Already in evidence_wiring/detector_runtime before this pass. Listed here because the original critique lumped them with the unwired set -- verified live, flag-gated. |
| cog4_gates/ecosystem_feed.py | **QUARANTINED** | Advisory parsers (OSV/Wordfence/Patchstack/WPScan) + enrich_finding; no caller, no feed files in pipeline. Intended stage: Cog6 enrichment after feeds land as artifacts. Duplicates wp_audit_harness/ecosystem.py's corpus index role -- pick one before wiring. |
| cog3_graph/duckdb_store.py | **QUARANTINED** | MergeDaemon (only-writer DuckDB core) + cog3_graph/duckdb_schema.sql + duckdb_contracts/. No production caller (tests only). Intended stage: replace/extend cog4_gates/duckdb_layer.py per ADR-0002 when a daemon process exists; do not run two DuckDB authorities. |
| cog4_gates/duckdb_layer.py | **QUARANTINED** | Analytics layer over SQLite shards (WP_AUDIT_DUCKDB). Tools-only (tools/migrate_sqlite_to_duckdb.py is standalone). Intended stage: batch/cross-shard analytics job, not the per-run kill path. |
| cog1_intake/sieve.py | **WIRED** | pipeline.py Cog1, behind WP_AUDIT_ZIP_STREAM_SIEVE_AST_CACHE (read-only decision record; never kills on filename). |
| wp_audit_harness/cache/ast_cache.py | **WIRED** | Cog3Indexer._parse_file consults it under the same sieve flag (WP_AUDIT_AST_CACHE_DIR, default <graph-db dir>/ast_cache). Was credited by the flag name but never called -- that is now fixed. Hit only on hash+parser-version match, and never overrides a live bridge result. |
| cog3_graph/state_flow/ | **WIRED (partial)** | detector_runtime._state_flow emits writes (verdict unknown / reader_context_unresolved -- honest). Full writer->reader pairing needs workspace pass; privilege_crossing above is blocked on it. |
| cog4_gates/state_flow.py | **WIRED** | semantic_evidence.extract_state_flow_chains + wp_audit_harness/ecosystem.py consume StateFlowIndex/extract_state_accesses. |
| cog3_graph/summaries/ | **WIRED (evidence)** | evidence_wiring (hook/call edges, caller-guard proof upgrade). Flag WP_AUDIT_HOOK_MEDIATED_SUMMARIES. |
| wp_audit_harness/dashboard_export.py | **WIRED** | pipeline._finalize_summary, best-effort, never breaks the run. |

## Promotion rules (for quarantined modules)

1. Wire into an existing seam (detector_runtime / evidence_wiring /
   run_cog4_pipeline), not a new parallel pipeline.
2. Evidence verdicts stay evidence: a module's internal 'killed' becomes
   'unknown' unless the Cog4 gates own the kill (guard_prover exception:
   dominating-guard proof with receipt, already gate-checked in G2/G3).
3. Any flag that can change kill decisions must enter the Cog4 decision
   fingerprint, or cached OPEN candidates silently keep stale verdicts.
4. Update this table in the same commit as the wiring.
