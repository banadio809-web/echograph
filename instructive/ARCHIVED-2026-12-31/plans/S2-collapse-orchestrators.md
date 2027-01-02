# S2 — Collapse the two orchestrators

## Goal
Delete pipeline.execute_cog_stage (~700 lines, pipeline.py:2648-end). Stage execution becomes parameters of the one orchestrator: PipelineConfig.entry_stage + existing stop_after. Then resolve ENTRY_POINT_MATRIX.md divergences #1-#5 in code.

## Current state
- Two wirings: _run_pipeline (pipeline.py:1342-~2530, fresh runs) and execute_cog_stage (pipeline.py:2648-, resume/one-stage). The duplicate has already diverged: single-stage cog3 builds Cog3Indexer with defaults only (no bridge flags — matrix #3 sharpest case); triage_mode validation differs ({mock,real} vs {mock,adapter,real}).
- Only callers of the duplicate: thin delegate stage_api.py:456, MCP _handle_cog_stage (mcp_server.py:551), tests/test_stage_api.py, tests/test_run_receipt_entrypoints.py. No other prod callers.
- _run_pipeline already supports early exit: _should_run(stage, stop_after) (pipeline.py:754) checked at cog2/3/4/5/6 boundaries. The collapse seam is skip-into-the-pipeline at entry_stage with loaded RunEvidence, not a second wiring.
- Partially advanced by milestone 3 + uncommitted tree work: run_batch_audits returns degraded + run_receipt (stage_api.py:620); batch.py:312 records degraded bool; dashboard app.py:219/225 copies degraded. Still missing: degraded_reasons on batch/dashboard, applied stop_after on batch summary, bridge flags on batch/stage paths (dashboard already forwards them in the uncommitted tree — ScanIn app.py:122-129 + build_command).

## Step 1 — entry_stage parameter (the collapse)
1. PipelineConfig (pipeline.py:175): add entry_stage: str = cog1; validate both fields in STAGES and entry_stage <= stop_after.
2. In _run_pipeline: entry_stage=cog1 is today's fresh intake. Otherwise load RunEvidence.load(run_dir) (stage_api contract), verify run_id if supplied, satisfy prerequisites via existing _read_manifest_artifact (:2557) / _run_state_for_operation (:2574) (existence + SHA-256 checks), skip cogs before entry_stage with a _skip_before guard beside _should_run, then run the same cog blocks.
3. Keep the cog1 guard: existing manifest at run_dir -> error 'use a later Cog operation to resume it', now in the cog1 branch.
4. Skipped-cog counts/stages come from manifest records, not zeros. _finalize_summary (:2467) must not reset earlier stage records to pending on a resumed run — main regression surface.
5. Delete execute_cog_stage. Keep _operation_payload (:2584) and _emit_single_stage_receipt (:2611) — payload/receipt shape is pinned by test_stage_api + test_run_receipt_entrypoints.
6. stage_api.execute_cog_stage becomes a translator: arguments -> PipelineConfig(entry_stage=stage, stop_after=stage) -> run_pipeline -> _operation_payload. Public signature unchanged. Free wins: cog3 bridge flags, single triage_mode validation.

## Step 2 — degraded propagation (matrix #1, #2)
- batch.py record (:312): add degraded_reasons, degraded_label, applied stop_after.
- batch_summary.json: top-level stop_after, degraded_count.
- stage_api.run_batch_audits (:620): add degraded_reasons, stop_after.
- dashboard app.py:219,225 + trove allowlist (:54): degraded_reasons into summary, receipt summary, trove record.
Batch default stop_after=cog4 (batch.py:70) stays deliberate but recorded.

## Step 3 — bridge flags on all paths (matrix #3)
prefer_php_bridge / require_php_bridge / allow_python_fallback / allow_tree_sitter_fallback exist only on CLI + PipelineConfig today. Thread through: BatchConfig (batch.py:64) -> config (:294); run_batch_audits kwargs (stage_api.py:596) -> config (:600); MCP run_audit schema -> PipelineConfig (mcp_server.py:510); dashboard already forwards (verify + keep). Stage path: free after Step 1. Preserve CLI mutual-exclusion validation (__main__.py ~:360 -> exit 2).

## Step 4 — per-plugin isolation in run_batch_audits (matrix #5 half)
stage_api.py:577-640: wrap each iteration try/except; exception -> record status failed + error_type/message/index/slug, continue; aggregate completed/failed/incomplete/degraded counts. batch.py already isolates (~:341) — mirror it. BridgeRequiredError becomes a per-plugin failed record here (library); CLI single-run keeps clean exit 2.

## Step 5 — unified exit codes (matrix #4)
0 = completed (degraded/incomplete still 0; reasons in-band); 1 = exception/plugin failure (tighten batch.py:434 — today returns 0 if any plugin completed despite errors); 2 = chain-fail / bridge-conflict / fail-closed refusal. Extend 2 to cog7_seven/batch.py:324 (currently always 0). Library surfaces return structured status, no exit. Document in ENTRY_POINT_MATRIX.md; mark divergences #1-#5 resolved.

## Out of scope
#8 cog7-as-separate-universe (only its exit code unifies), #9 dashboard demo. Uncommitted S1 tree work stays out of S2 commits.

## Tests
- New: resume at cog3/cog4 via entry_stage => receipt chain identical to a fresh run stopped at the same cog; bridge refusal surfaces on stage/batch/MCP paths; degraded_reasons in batch record/summary/dashboard; run_batch_audits survives one exploding plugin; exit-code subprocess tests (CLI, batch, cog7 batch).
- Existing: test_stage_api, test_run_receipt_entrypoints, test_parser_consolidation, test_env_flag_registry, test_cog4_cache.

## Acceptance
grep execute_cog_stage pipeline.py empty; one orchestrator; divergences #1-#5 closed in code + matrix updated; ~700 lines deleted.
