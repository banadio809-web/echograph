# Entry-point matrix — Milestone 1: inventory & freeze

Frozen behaviour snapshot (2026-12-30, commit 942d990 baseline). Nothing is
deleted or changed by this document; it records what each entry point does
today so later dedupe can be judged against it. Line refs are to the files
named in each row.

> **Post-freeze note (autopsy round 2 quick wins):** the CLI now turns a
> fail-closed parser refusal (`BridgeRequiredError`, e.g.
> `--no-python-fallback` without a working bridge) into a clean
> `ERROR: ...` + exit 2 instead of a traceback, and Cog3 guarantees
> `degraded=True` always carries at least one `degraded_reasons` entry.
> The divergences below (stop_after defaults, degraded-blind batch/
> dashboard, unreachable bridge flags) are otherwise still live.

> **Divergence closure update (final pass):** divergences 1–9 are closed —
> no entry point was deleted. stop_after/triage are now recorded by
> batch/stage_api/dashboard; bridge flags and Cog2 policy overrides
> (`--program-policy`, `--own-bounty`, `--mvdp-index`, `as_of`) are
> expressible via batch, `run_batch_audits`, MCP `run_audit`/batch/cog3,
> dashboard `ScanIn`, and single-stage cog3; `run_batch_audits` isolates
> per-plugin failures and returns an aggregate; both batch CLIs exit
> non-zero on any error/skip (partial failure is failure); cog7
> zip-missing plugins are no longer marked processed and retry when the
> zip arrives; dashboard demo mode stays explicitly receipt-less.
> Each closure is pinned in `tests/test_divergence_closure.py`.

> **S2 update (orchestrator collapse):** the duplicate stage wiring
> (`pipeline.execute_cog_stage`, ~700 lines) is deleted; `stage_api.execute_cog_stage`
> is now a translator onto `PipelineConfig(entry_stage=..., stop_after=...)` /
> `_run_pipeline`, so bridge flags, `triage_mode` validation, and the cog1
> existing-manifest guard are single-sourced. `degraded_reasons`/`degraded_label`
> and applied `stop_after` are recorded on batch records, `batch_summary.json`
> (with `degraded_count`), `stage_api.run_batch_audits` results, and dashboard
> summary/receipt/trove. Exit codes unified: **0** completed (degraded counts
> as completed), **1** harness exception / any plugin failure (batch: any error
> or nothing completed), **2** chain failure / bridge conflict / fail-closed
> refusal (CLI; cog7 batch exits 1 on errors/zip-missing, candidate/http_probe
> exit 1 on errors). cog7 batch (#8) and dashboard demo mode (#9) remain
> documented divergences.
>
> **S7 update (receipt unification):** `run_receipt.json` (schema 1.1.0) is
> formally the ONLY cross-stage chain of record: its `stage_chain` hash-links
> every stage entry (prev_hash + artifact digests) on every entry point —
> fresh, stage-API, batch per-plugin, MCP, dashboard-triggered. Per-cog
> chains (summary/manifest `receipt_chain`, cog4 ledger, cog5 receipts) are
> cog-local integrity only, labelled `chain_scope: "cog-local"`. Presence
> and verification are separate fields (`run_receipt_status:
> {present, verified, status}`) on stage payloads, batch records/summaries
> (`receipts: {present, verified, unverified, missing}` aggregates — the
> batch summary is an index, not a chain), stage-API batch results, and the
> dashboard (trove rows without the field render `unknown`, never verified).
> Resumed executions extend the chain, never rewrite it; a foreign/corrupt
> receipt fails the append in-band (`coverage.run_receipt_append`). eg
> migrations gained sha256 checksums with verify-before-apply + honest
> `checksum_backfilled` stamping. See `docs/plans/S7-unify-receipts-eg-checksums.md`.

> **S8 update (policy-plane hygiene):** `policies/loader.validate_against_schema`
> is now the single mandatory validator (`jsonschema>=4.18,<5`, Draft202012
> via `validator_for`, imported at module top: a missing package fails at
> import, never a silent subset downgrade). The hand-rolled subset validator
> and every when-installed branch are deleted; decision/manifest/
> stage_api/run_receipt all route schema validation through the plane.
> One stamp+hash `_SchemaCache` (`path, mtime_ns, size, sha256`) backs every
> consumer; `load_policy` and `cog2.load_policy_bundle` are cached with
> deep-copies on hit. No entry-point behaviour changes.

## Entry points

| # | Entry point | Input format | Stage execution path | Policy-loading path | Parser / degraded reporting | Receipt / summary produced | Dedupe behaviour | Failure handling | Output location | Exit-code behaviour |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | CLI pipeline (`python -m wp_audit_harness`, `wp_audit_harness/__main__.py:250`) | argv: `--plugin-zip`/`--plugin-dir` (exactly one), `--out-dir`, engine flags, scan-mode, bridge flags (`--no-php-bridge`, `--require-php-bridge`, `--allow-tree-sitter-fallback`, `--no-python-fallback`), triage/scanner/echospider flags | Full `_run_pipeline` (Cogs 1→`stop_after`, default cog6; scan-mode may override to cog4 etc.) via `run_pipeline` (`pipeline.py:772`), which wraps storage/context + receipt finalisation | `_prepare_policy_dir` (repo `policies/` copy, optional `--program-policy` / `--own-bounty` overlay into `cog2/effective_policies/`) → `cog2_eligibility.policy_loader.load_policy_bundle` (schema-validated, fail-closed) | **Full**: `PipelineConfig.{prefer,require}_php_bridge`, `allow_python_fallback`, `allow_tree_sitter_fallback` wired to `Cog3Indexer`; `summary.degraded`/`degraded_reasons` + stage `DEGRADED:` warnings + `coverage.cog3_php_bridge.degraded*`; `--no-php-bridge` prints stderr warning | `pipeline_summary.json` + run manifest (`run_manifest.json`, receipt chain) + per-stage artifacts | Cog1 `skip_if_seen` (registry) + incremental fingerprint + Cog6 dedupe cache (when configured) | Missing requested engines → RuntimeError before plugin 1; exceptions → `{"status":"error",...}` JSON on stderr, rc 1; receipt-chain failure → rc 2 | `--out-dir` (default ./audit_out) + `wpharness_home` storage | 0 = chain ok; 1 = exception; 2 = chain not ok or `--require-php-bridge`+`--no-php-bridge` conflict |
| 2 | `stage_api.run_batch_audits` (`wp_audit_harness/stage_api.py:552`) | Python API: `out_dir`, `plugins: list[dict]` (1–25, each exactly one of `plugin_dir`/`plugin_zip`, optional `slug`), `run_php_worker` kwarg | Loops `run_pipeline(PipelineConfig(...))` per plugin — always `offline=True`, `triage_mode="real"`, `stop_after="cog6"`, bridge defaults untouched | Delegates to `run_pipeline` → same `_prepare_policy_dir`/`load_policy_bundle` path; **no** program-policy/own-bounty/as_of/mvdp overrides possible | **Indirect**: bridge flags are whatever `PipelineConfig` defaults are (prefer bridge, python fallback on, tree-sitter off, require off); degraded visible only if caller reads `summary.stages`/`counts` — the returned dict filters artifacts but keeps `stages` verbatim | Per-plugin `pipeline_summary.json` + run manifest under `out_dir/plugin-NNNN/`; function returns aggregate `{count, results[]}` with run status derived: all OK→completed, OK/INCOMPLETE→incomplete, else failed | None at this layer (relies on pipeline Cog1 seen-check only if enabled — it is not) | ContractError on bad input (0/26+ entries, both/neither target, missing path); per-plugin pipeline exceptions propagate (no per-plugin catch) | `out_dir/plugin-0001`, `plugin-0002`, ... | N/A (library; raises). MCP wrapper surfaces as tool error |
| 3 | `wp_audit_harness/batch.py` (`run_batch`, CLI `main:380`) | Queue file (JSON list / JSONL / slug-per-line, entries may carry `zip_path`/`version`/`skip_metadata`) + WP.org metadata cache; CLI flags mirror `BatchConfig` | Per-slug `run_pipeline(PipelineConfig(...))`, optional ThreadPool (`workers>1`); defaults: `stop_after="cog4"` (CLI) / BatchConfig default cog4, `offline` resolved by driver then forced True inside pipeline call, triage `adapter` if adapter given else `real` | Same `run_pipeline` policy path, plus pre-flight cache clears (npm scope, Cog2 decision schema, dedupe parse, scope policy) at batch start; metadata via Cog1 fetcher cache (TTL, offline-miss = explicit per-plugin error) | **Blind**: builds `PipelineConfig` without any bridge flags → defaults; `batch_summary.json` records only `php_worker_status` per plugin; `summary.degraded` never read or recorded | `batch_state.json` (checkpoint, atomic), `batch_summary.json`, `triage_queue.jsonl`, per-plugin pipeline summaries/manifests | Resume: `batch_state.json` done-map keyed slug+version skips re-runs; Cog1 workspace removed after run unless `--keep-workspaces`; `skip_if_seen=config.resume` passed to pipeline | Fail-fast RuntimeError before plugin 1 if requested engines missing; per-plugin exceptions caught → recorded in `errors`, queue continues; corrupt checkpoint JSON → fresh state | `out_dir/<slug>/` per plugin + `out_dir/batch_summary.json`, `triage_queue.jsonl` | CLI: 1 if errors and nothing completed, else 0. Library raises only on engine-missing |
| 4 | `cog7_seven/batch.py` (`run_batch:47`, CLI `main:235`) | `findings.ndjson` (scanner-bridge findings, grouped by `slug@version`) + `plugins_dir` (`<slug>.<version>.zip`) + accounts/daemon/worker paths, base URL, container, roles | **Not the Cog1–6 pipeline**: per-plugin `run_echospider_pipeline(EchoSpiderConfig)` — activate plugin in lab container, role-crawl, label, join static candidates | None (no Cog2 policy bundle; eligibility comes from the findings file itself) | **None**: no PHP bridge, no Cog3 indexing (static side is precomputed findings); no degraded concept | `bookmark.json` (atomic, updated per plugin), global `joiners.jsonl` + `labels_all.jsonl`, per-plugin `findings.ndjson`/`labels.jsonl`/`joined_candidates.jsonl` | Resume: `processed_plugin_keys` in bookmark skips done `slug@version`; missing zip → counted `skipped_no_zip`, marked processed, never retried | Per-plugin exceptions caught → `errors+=1`, `last_result=error:<type>`, bookmark still written, loop continues; malformed finding lines silently skipped | `out_dir/plugins/<slug>_<version>/` + top-level bookmark/joiners/labels files | CLI: **always 0** (even with errors) — `main` returns 0 unconditionally |
| 5 | Dashboard (`control-panel/backend/app.py`, `POST /api/scans` → `run_harness:161`) | JSON `ScanIn{target, target_type(zip\|dir), mode?, engines[{id,on}], out_dir, stop_after, triage_mode, max_tokens?, offline}`; auth header; optional SCAN_ROOTS confinement on non-loopback | Subprocess: `python -m wp_audit_harness --<target_type> <target> --out-dir ... [--scan-mode M \| engine flags] --offline? --stop-after ... --triage-mode ...` (`build_command`); `SCAN_MODE=demo` simulates stages without running anything | Delegates entirely to the CLI subprocess (same policy path); dashboard itself loads no policies | **Drops it**: subprocess runs with default bridge flags (no `--no-php-bridge`/`--require-php-bridge` ever emitted by `build_command`), and the backend reads only `plugin_slug/version/triage_mode/stop_after/counts/artifacts` from the summary — `degraded`/`degraded_reasons` are never surfaced to the UI or trove record | In-memory scan dict + trove JSONL (`var/echograph-trove/index.jsonl`, append-only); reads `pipeline_summary.json` + `cog4/cog4_summary.json` for display findings | None (each scan is a fresh subprocess/out_dir; no resume) | Target-not-found / outside SCAN_ROOTS → scan marked failed immediately, no subprocess; subprocess rc!=0 → status failed (or completed_partial if summary parseable); summary JSON parse error → high-severity finding; stage inference from stdout keyword matching is cosmetic only | Trove dir + scan `out_dir`; live events via websocket broadcast | HTTP 200 with scan object (async); scan status field carries outcome (completed/completed_partial/failed); subprocess rc folded into status, never returned to caller |
| 6 | MCP server (`wp_audit_harness/mcp_server.py` — bonus, found during inventory) | JSON-RPC tool args; paths resolved against allow-roots (`_resolve_allowed_path`) | `run_audit` → `run_pipeline` (offline forced True, scan-mode preset supported, caches resolved); `run_cog_stage` → `pipeline.execute_cog_stage` (single-Cog path, row 7); `batch_audit` → `run_batch_audits` (row 2) | `run_audit`: pipeline policy path (no program-policy arg exposed); stage path: arguments passthrough | `run_audit`: PipelineConfig defaults (no bridge flags in schema → bridge-preferred defaults); returns full `summary.to_dict()` so `degraded` **is** visible. Single-stage cog3 (row 7) exposes degraded in coverage | Tool result JSON (summary dict / stage payload / batch aggregate) + on-disk run artifacts | Same as underlying path | ValueError on path/arg validation; pipeline exceptions propagate as tool errors | Caller-supplied `out_dir`/`run_dir` within allow-roots | N/A (tool call; errors in-band) |
| 7 | Single-stage path: `pipeline.execute_cog_stage` via `stage_api.execute_cog_stage` (`pipeline.py:2577`, `stage_api.py:456`) | `run_dir` + JSON `arguments` dict (run_id must match manifest after cog1); cog3 reads only `incremental`; cog2 reads `program_policy/own_bounty/as_of/mvdp_index` | Exactly one Cog per call; prerequisites enforced via manifest artifacts (`workspace_manifest`, `eligibility_decision`, ...) and `execute_stage_operation` (`stage_api.py:428`) start/finish recording | Cog2 stage uses same `_prepare_policy_dir`+`load_policy_bundle`; other stages load whatever the manifest/artifacts carry | **Partially configurable**: cog3 stage constructs `Cog3Indexer(...)` with **defaults only** (`pipeline.py:2690`) — `prefer_php_bridge`/`require_php_bridge`/`allow_*` are NOT read from arguments. Degraded label still computed by the indexer and written to coverage + stage warnings, but a caller cannot request fail-closed or no-bridge here | Run manifest updated in place (`run_manifest.json` stages/coverage/versions/cache_provenance) + stage artifacts under `run_dir/cogN/`; returns `_operation_payload` (stage, status, artifacts, coverage, warnings) | Incremental cog3 fingerprint (when `incremental=true`); manifest resume by run_id (cog1 refuses if manifest exists) | `RunContractError` on unknown stage, run-id mismatch, missing prerequisite artifact, unsafe `rel_files` (cog4), invalid limits (cog5); stage failure marks stage `failed` then re-raises | `run_dir/cog1../cog6/` | N/A (library; raises) |
| 8 | Test helpers invoking stages/pipeline directly | Fixture trees written to tmp dirs; direct `PipelineConfig(...)` / `execute_cog_stage(stage, run_dir, args)` / `run_batch(...)` calls | Same code paths as rows 1/3/4/7, chosen per test; `cog7_seven/batch` tests monkeypatch `run_echospider_pipeline` (no daemon/lab touched) | Whatever the helper passes (usually defaults → repo `policies/`); stage-API tests pass `as_of` explicitly | Defaults (bridge preferred). `tests/test_parser_consolidation.py` is the only suite exercising `--no-php-bridge`/startup-failure degraded labelling and fail-closed modes, at the `Cog3Indexer` level | tmp-dir artifacts; assertions on summary/manifest/bookmark/state files | Mirrors production resume behaviour (e.g. echospider batch resume test asserts second run does not re-invoke pipeline) | Exceptions propagate; monkeypatches replace daemon/subprocess boundaries | pytest tmp dirs | pytest exit code |

## Semantic divergences found (the point of this milestone)

1. **stop_after defaults differ silently.** CLI/batch defaults: CLI `cog6`
   (`__main__` argparse) unless a scan-mode overrides; `wp_audit_harness/batch.py`
   defaults `cog4` both in `BatchConfig` and CLI; `run_batch_audits` hardcodes
   `cog6`. Same queue of plugins therefore produces different depth of audit
   depending on entry point, with nothing in the outputs stating which default
   was applied (batch_summary does not record stop_after).
2. **Degraded visibility is entry-point dependent.** CLI and MCP `run_audit`
   surface `summary.degraded`. `run_batch_audits` returns stages verbatim (visible
   if read). `wp_audit_harness/batch.py` never reads `summary.degraded` — its
   `batch_summary.json` goes out degraded-blind. The dashboard actively drops
   the fields when copying the summary. A batch/dashboard run can be fully
   degraded (Python-fallback parser for every plugin) while every
   operator-facing artifact says nothing.
3. **Bridge controls are unreachable from three entry points.**
   `--require-php-bridge` / `--no-php-bridge` / `--allow-tree-sitter-fallback` /
   `--no-python-fallback` exist only on the CLI (and in `PipelineConfig`).
   `run_batch_audits`, both batch drivers, the dashboard command builder, and
   the single-stage cog3 path (`pipeline.py:2690` constructs `Cog3Indexer` with
   defaults) cannot request fail-closed or fallback-free operation. The
   single-stage path is the sharpest case: it computes the degraded label but
   offers no way to refuse degraded output.
4. **Exit-code contracts are mutually inconsistent.** CLI: 0/1/2
   (chain-failure is 2). `wp_audit_harness/batch.py`: 1 only when errors exist
   *and* nothing completed (partial failure is success). `cog7_seven/batch.py`:
   always 0, even when every plugin errored. Dashboard: outcome folded into a
   status string. `run_batch_audits`: raises instead of returning a status.
   Automation wrapping these cannot use one convention.
5. **Failure isolation differs.** All batch drivers catch per-plugin exceptions
   and continue. `run_batch_audits` does not — plugin 3 of 25 raising aborts
   plugins 4–25 with no aggregate result, leaving plugin-0001/0002 artifacts
   orphaned with no batch-level record.
6. **Policy overrides exist on only some paths.** `--program-policy`,
   `--own-bounty`, `--mvdp-index`, `as_of` are honoured by the CLI and by the
   single-stage cog2 path, but are inexpressible via `run_batch_audits`, both
   batch CLIs, MCP `run_audit`, and the dashboard (which never forwards them).
   Batch runs therefore always evaluate against repo-default policies.
7. **Triage mode defaults differ.** CLI default `real`; `run_batch_audits`
   forces `real`; `wp_audit_harness/batch.py` forces `adapter` when an adapter
   is configured (a constructor-only capability no CLI exposes); dashboard
   forwards the form value. Same corpus, different Cog5 semantics.
8. **cog7 batch is a different universe, coupled only by file convention.**
   It never invokes Cog1–6, loads no policies, and produces no run manifest;
   its dedupe is joiner-based (`static_candidate_id` presence) and its resume
   bookmark marks zip-missing plugins processed forever (a later-arriving zip
   at the same slug@version is never retried).
9. **Dashboard demo mode is a silent stand-in.** With `SCAN_MODE=demo` (the
   default on Render per `control-panel/backend/app.py:6`), scans complete
   with simulated stage events and zero artifacts — indistinguishable in the
   scan record from a real harness run unless the reader knows the mode.

## Freeze statement

As of this commit the behaviours above are the baseline. Milestone 2+ dedupe
work must either preserve each divergence deliberately (documented here) or
change it with a test that pins the new behaviour. Nothing in this milestone
alters runtime behaviour.
