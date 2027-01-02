# Echograph Full Implementation Roadmap

**Created:** 2026-12-28
**Goal:** Turn the recent foundation modules into a cohesive, production-grade
EchoGraph system where every detector contributes evidence to ranking, triage,
and scorecards, and every change is measured against a frozen test corpus.

## Current implementation footprint

| Area | Status | Notes |
| --- | --- | --- |
| Plan 02 — ZIP sieve + AST cache | Foundation | Sieve/CLI, flag-gated pipeline summary and cache module |
| Plan 04 — Actor lattice | Foundation | Registration extractor, hooks/REST/menu actors, actor summary |
| Plan 05 — Guard dominance prover | Foundation | Function-scoped proofs, normal/caller guards, compound conditions |
| Plan 06 — Nonce exposure graph | Foundation | Mint/verify pairing, exposure classification, pipeline artifact |
| Plan 07 — Closure/prerequisite solver | Foundation | Feature/dependency/unresolved-call scoring |
| Plan 08 — Value domain | Foundation | Sanitizer-context table, target solver |
| Plan 09 — Function summaries | Foundation | Function summaries, hook/call edges, caller guard/actor use |
| Plan 10 — Mass assignment | Foundation | Option/user/post key-control detection |
| Plan 11 — Type-juggling oracle | Foundation | Comparison/helper classification |
| Plan 12 — File model | Foundation | Upload/path/archive classification |
| Plan 13 — SQL context | Foundation | Placeholder/context/identifier/ORDER BY modeling |
| Plan 14 — State flow | Foundation | Writer/read matching and read-context mismatch |
| Plan 15 — Chain synthesizer | Foundation | Primitive-chain synthesis rules |
| Plan 16 — Sibling asymmetry | Foundation | Guard comparison across same-operation handlers |
| Plan 17 — Patch-variant miner | Foundation | Sibling/clone amplification |
| Plan 20 — Triage slice | Foundation | Slice builder, labels, active selector |
| Scorecard/evidence wiring | Foundation | Reports + feature-flag pipeline hooks |
| Remaining plans | Not started | 01 EV scheduler, 03 fresh-diff queue, 18 router, 19 lab confirmer, 21 portfolio, 22 mutant factory |

## Workstreams and order

### W1 — Unify the evidence/dataflow contract
1. Have every detector emit one validated JSONL record type with receipt and
   unknown reasons.
2. Add schema validators and malformed-record rejection tests for all records.
3. Ensure pipeline summary exposes counts/unknown reasons for every detector.
4. Make all feature flags appear in `run_manifest.execution` and config hashing.
5. Avoid duplicate work: reuse `function_summaries`, `actor_lattice`,
   `guard_proofs`, and `triage_slices` across detectors.

### W2 — Make detection feed decisions instead of just artifacts
1. Add an explicit evidence merge step before Cog 5/Cog 6:
   - apply dominating guards to down-rank/kill
   - apply file/path/SQL/value-domain/kill flags
   - apply state-flow/chain/sibling evidence as candidate annotations
   - preserve unknown as unknown, never silently promote
2. Add field `evidence` to each survivor/triage slice with source module,
   receipt, verdict, and unknown reason.
3. Add regression tests that a known dominating guard exits the export survivor
   list and that a known unflagged candidate remains reviewable.

### W3 — Complete the remaining plans
1. **Plan 01 / Plan 03:** EV scheduler and fresh-diff queue on top of the
   existing ledger/registry; record decisions and expected value.
2. **Plan 18:** duplicate predictor and program router using labels/installs.
3. **Plan 19:** lab differential confirmer connecting top candidates to
   `runtime_lab`.
4. **Plan 21:** portfolio optimizer using report slots/rejection budget.
5. **Plan 22:** mutant calibration factory and known-positive fixture corpus.
6. **Plan 07/11/15/16/17:** add real-workspace extractors and wire their
   outcomes into the evidence merge step.

### W4 — Accuracy and calibration loop
1. Generate a frozen dev/eval split from fulltest/history; keep evaluation
   set sealed.
2. Extend `scorecard.py` with per-class precision/recall, top-10 precision,
   false-positive reason counts, and per-detector precision.
3. Add known-positive and hard-negative fixtures for every detector.
4. Require every change to include:
   - positive fixture
   - negative/patched fixture
   - metric delta
   - no regression on seed controls/eval set
5. Track EV per human minute and report false-positive/rejection risk.

### W5 — Runtime and lab integration
1. Connect Plan 19 and top-tier survivors to isolated `runtime_lab`.
2. Add benign marker differentials and state snapshots; never live sites.
3. Convert lab results into signed witness bundles with replay/receipts.
4. Keep proof videos/screenshots optional and generated only for Wordfence
   scope where required.

### W6 — Reliability and performance
1. Add memory guards/caps to large-plugin scanning; avoid repeated full file
   reads.
2. Retry transient `MemoryError`/timeout failures in batch with a separate
   retry queue.
3. Track per-stage runtime/RSS per plugin; benchmark sieve and summary costs.
4. Add corpus-level resume/idempotency tests.
5. Make fulltest runner safe under interrupted workers (clear stale leases).

### W7 — Product surface and developer experience
1. Add one `wp-audit evidence`/`scorecard` command combining run metrics.
2. Document every feature flag with default-off behavior and rollback.
3. Add CLI examples for sieve, actor, guard-proof, nonce-graph,
   mass-assignment, value-domain, state-flow, and summaries.
4. Keep `instructive/ECHOGRAPH_MEMORY.md` and this roadmap current.

## Milestones

### M1 — Evidence integration gate
- [ ] All implemented detectors emit schemas + receipt records.
- [ ] Evidence merge step wired behind flags.
- [ ] Pipeline summary exposes detector outcomes across the full pipeline.
- [ ] Regression suite green on all maintained tests.

### M2 — Detector completeness gate
- [ ] Every Wave 2/3 foundation has a workspace extractor and CLI.
- [ ] Required fixtures are in pytest and all active detectors pass them.
- [ ] No detector silently converts UNKNOWN to clean.

### M3 — Calibration gate
- [ ] Scorecard reports per-class metrics on labeled dev set.
- [ ] Sealed evaluation set run is reproducible and held out.
- [ ] False-positive reasons and unknown actor rates trend downward.

### M4 — Automated loop gate
- [ ] Batch runner retries transient failures safely.
- [ ] Label capture feeds scheduling/routing/calibration exports.
- [ ] Lab confirmation is gated and replayable for high-EV candidates.

## Immediate next tasks

1. Add a shared evidence `slots`/merge in pipeline between Cog 4 and Cog 5.
2. Add an `evidence_summary` field to `triage_slices` and `pipeline_summary`.
3. Add `--retry-failed`/stale-lease handling to the fulltest runner.
4. Implement real-workspace extractors for Plans 07, 11, 15, 16, 17.
5. Add Plan 01 EV scheduler and Plan 03 fresh-diff queue modules.
6. Extend scorecard with per-class precision/recall and regression deltas.
7. Add long-run stability checks and memory caps before restarting a full
   3,156-plugin pass.

## Cog 7 — Seven-system graph contract, adapters, obligations, closure

New package `cog7_seven/` implements the graph layer for the seven-system roadmap:

1. **Graph contract** (`contract.py`): deterministic sealed nodes for principal,
   resource, code_location, version, observation, obligation, verification; edges
   for observes/exposes/guards/authorizes/changes/shares_component/verified_by/
   refuted_by. Every record carries a SHA-256 receipt.
2. **Evidence adapters** (`adapters.py`): static handler inventory, snapshot diff,
   corpus fingerprint (clone/library correlation), crawler observations, runtime
   state. Each preserves source, timestamp, confidence and is fail-closed.
3. **Obligation checks** (`obligations.py`): authorization, confidentiality,
   state_transition, value_conservation. Candidate signals are never promoted by
   the adapter layer.
4. **Dynamic closure** (`closure.py`): only an isolated-lab result with a receipt
   and an explicit binding can promote an obligation to verified_violation.

### Fast scanner bridge (Go/PHP utility -> EchoGraph)

- `cog7_seven/scanner_bridge.py` maps `findings.ndjson` from
  `Downloads/wp-audit-utility` into `schema/echograph/candidate.schema.json`
  envelope (`origin=echograph_adapter`), normalized entrypoint kinds, guard
  observations, call-path evidence, and candidate obligations.
- Pipeline wiring is opt-in: `--scanner-bridge` plus
  `--scanner-binary`/`--scanner-manifest` or `--scanner-findings`, and optional
  `--scanner-lab-results` for closure. Writes `cog7/scanner_candidates.jsonl`,
  `cog7/obligations.jsonl`, and `cog7/closure.json`.
- Feature flag: `WP_AUDIT_SCANNER_BRIDGE` (default off; included in config hash).

Remaining seven-system layers to implement next: rendered exposure crawler
driver, SVN/changelog ingestion, read-side IDOR record/owner classification,
browser/JS taint surface, business-logic oracles, and systematic feature/config
state exploration.
