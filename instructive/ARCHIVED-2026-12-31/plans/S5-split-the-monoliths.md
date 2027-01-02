# S5 — Split the monoliths

## Goal
candidates.py (5,291 LOC) and pipeline.py (3,106 LOC at HEAD; ~3.4k with the duplicate stage path) are the maintenance ceiling. Extract per-rule candidate extractors and per-stage implementations into modules along seams that already exist. Behaviour-preserving: same outputs, same receipts, tests green after each extraction.

## Current state (verified)
### candidates.py (wp_audit_harness/echograph/candidates.py)
One file, three jobs, clear seams by function ranges:
- Text/parse utils (:52-320): strip_comments, match_delim, split_args, string_literal, extract_functions, parse_callback, extract_entrypoints
- Taint + guards (:398-2380): compute_taint, classify_name_control (:735, ~260 lines), guards_before (:1766), capability detail (:1576), token/nonce guards (:2742-3883+)
- Rule analysis: analyze_body (:2382) — the giant; filter/REST/callback resolution (:3043-3673), nonce mint patterns (:4414)
- Entry: scan_plugin (:5178) + scan_corpus + CLI main (tail).
Consumed by cog4_gates/pipeline.py:521 (scan_plugin as _sp) and fingerprint-hashed whole-file (pipeline.py:137 echograph_candidates_sha256 — splitting changes the hash input; fingerprint must hash the package tree).

### pipeline.py (wp_audit_harness/pipeline.py)
- Config/summary (:175 PipelineConfig, :292 PipelineSummary)
- Adapters (:320-754): policy dir prep, cog4->cog5 bridge, cog6 adapters
- _run_pipeline (:1342-~2530): six cog blocks inline
- Finalize (:2467 _finalize_summary, :2444 durations) — run-receipt/dashboard-export wiring is the proven seam pattern to copy
- Duplicate stage path (:2648-) — deleted by S2 first; S5 assumes S2 done
- Cog7 helpers (:869 feedback, :1023 echospider, :1070 scanner bridge)

## Plan
### 0. Prerequisite: S2 lands first (orchestrator collapse removes ~700 lines and the _finalize_summary resume hazard). Do not split around a duplicate.

### 1. candidates.py -> wp_audit_harness/echograph/candidates/ package
Move in dependency order, re-exporting from candidates/__init__.py so 'from ...candidates import scan_plugin' never breaks:
1. textutil.py — :52-320 string/delimiter/function extraction.
2. taint.py — compute_taint, _source_of, assignments, name-control classification.
3. guards.py — guard dominance, capability detail, token/nonce guards, permission guards.
4. registry.py — class hierarchy, filter registry, callback resolution.
5. rules/ — per-rule extractors carved out of analyze_body one rule at a time (start with self-contained families: nonce-mint :4414, option sinks, REST permission callbacks). Each rule = pure function (body, ctx) -> list[candidate], registered in a RULES list; analyze_body becomes the dispatcher. This is the long pole — one rule per commit, golden-output test per rule.
6. scan.py — scan_plugin/scan_corpus/CLI main (thin).
Update cog4 fingerprint to hash the candidates/ tree (_hash_tree).

### 2. pipeline.py -> wp_audit_harness/pipeline/ package (or sibling modules)
1. config.py — PipelineConfig/PipelineSummary (dataclasses only).
2. adapters.py — :320-754 manifest/eligibility/survivor adapters + cog4->cog5 bridge.
3. stages/cog1.py ... cog6.py — each cog block from _run_pipeline as run_cogN(ctx) -> stage_record, ctx carrying config/storage/summary. _run_pipeline shrinks to sequencing + _should_run/entry_stage gates.
4. finalize.py — _finalize_summary, durations, registry finalize, receipt/dashboard writes (move first: best-tested seam).
5. cog7_hooks.py — feedback/echospider/scanner-bridge helpers.
Keep wp_audit_harness/pipeline.py as a re-export shim during migration; delete it only when nothing imports it directly (tests import run_pipeline from it — shim forever is acceptable if thin).

### 3. Order and cadence
S5 is last by design: one extraction per commit, targeted tests after each (test_cog4_cache, test_stage_api, test_run_receipt_entrypoints, echograph candidate goldens). Never batch two extractions in a commit.

## Tests
Existing suites are the regression net; add golden tests before carving analyze_body rules (fixture plugin -> candidate JSON snapshot). Fingerprint test: touching any candidates/ file changes cog4 fingerprint.

## Acceptance
No file > ~1,500 LOC in either package; analyze_body decomposed into registered per-rule functions; public imports unchanged; full targeted suite green at every step.
