# EchoGraph Dev Plans: Money-First Upgrades

Created 2026-12-26. Each plan is standalone and follows the same structure: problem, goals, non-goals, architecture, schemas, phased tasks with acceptance criteria, testing, metrics, risks, and open decisions.

North-star metric: validated finds per human hour and expected dollars per pending-report slot. Survivor count is not success.

## Build waves

- **Wave 1:** 02 sieve and cache, 04 actor lattice, 05 guard prover, 20 triage slice
- **Wave 2:** 01 EV scheduler, 03 fresh-diff queue, 07 closure solver, 08 value domain, 09 summaries, 12 file model, 13 SQL context, 18 router, 21 portfolio, 22 mutant factory
- **Wave 3:** 06 nonce exposure, 10 mass assignment, 11 type juggling, 14 state flow, 15 chain synthesizer, 16 sibling asymmetry, 17 patch variants
- **Wave 4:** 19 lab differential confirmer

## Plans

| No. | Plan | Wave | Effort | Dependencies |
| --- | --- | --- | --- | --- |
| 01 | [Expected-Value Bandit Scheduler](01-ev-bandit-scheduler.md) | Wave 2 | M, 1 to 2 weeks | 02 sieve features, 18 payout router, 20 labels |
| 02 | [Zip-Stream Sieve and Global AST Memoization](02-zip-stream-sieve-ast-cache.md) | Wave 1 | M, 1 to 2 weeks | None, foundational |
| 03 | [Fresh-Diff Race Queue](03-fresh-diff-race-queue.md) | Wave 2 | M, 1 week | 02 sieve, 01 scheduler, online fetcher |
| 04 | [Actor-Lattice Registration Solver](04-actor-lattice-registration-solver.md) | Wave 1 | M, 1 to 2 weeks | 02 sieve, 09 summaries for callbacks |
| 05 | [Guard-Dominance and Ineffective-Guard Prover](05-guard-dominance-prover.md) | Wave 1 | M to L, 2 weeks | 04 actor lattice, 09 caller summaries |
| 06 | [Nonce-Exposure Graph](06-nonce-exposure-graph.md) | Wave 3 | M, 1 week | 04 actor lattice, 05 guard prover |
| 07 | [Closure-Completeness and Prerequisite Solver](07-closure-completeness-prerequisite-solver.md) | Wave 2 | M, 1 week | 04 actor, 05 guard, 09 summaries |
| 08 | [Sanitizer-Context Lattice and Value-Domain Solver](08-sanitizer-context-value-domain.md) | Wave 2 | L, 2 to 3 weeks | 05 guard prover, 12 file model, 13 SQL context |
| 09 | [Hook-Mediated Interprocedural Summaries](09-hook-mediated-summaries.md) | Wave 2 | L, 2 to 3 weeks | 02 AST cache, 04 actor lattice |
| 10 | [Mass-Assignment and Key-Control Detector](10-mass-assignment-key-control.md) | Wave 3 | M, 1 week | 04 actor, 08 value domain |
| 11 | [Type-Juggling Comparison Oracle](11-type-juggling-comparison-oracle.md) | Wave 3 | S, 3 to 5 days | 04 actor, 08 value domain |
| 12 | [Upload-Executability and Path-Normalization Model](12-upload-executability-path-model.md) | Wave 2 | M, 1 to 2 weeks | 04 actor, 08 value domain |
| 13 | [SQL Query-Context Solver](13-sql-query-context-solver.md) | Wave 2 | M, 1 week | 08 value domain, 14 second-order state |
| 14 | [Second-Order State-Flow and Read-Context Mismatch](14-second-order-state-flow.md) | Wave 3 | L, 2 to 3 weeks | 09 summaries, 08 value domain, 13 SQL context |
| 15 | [Chain-to-Compromise Synthesizer](15-chain-to-compromise-synthesizer.md) | Wave 3 | L, 2 weeks | 10 mass assignment, 12 file model, 14 state flow |
| 16 | [Differential Sibling-Handler Asymmetry](16-sibling-handler-asymmetry.md) | Wave 3 | M, 1 week | 04 actor, 05 guard, 09 summaries |
| 17 | [Patch-Pair Variant Miner and Clone Amplification](17-patch-variant-clone-amplification.md) | Wave 3 | L, 2 weeks | 02 AST cache, 03 freshness, 16 siblings |
| 18 | [Duplicate Predictor and Exclusive-Program Router](18-duplicate-predictor-program-router.md) | Wave 2 | M, 1 week | 01 EV scheduler, 07 prerequisites, 21 portfolio |
| 19 | [Lab Differential Confirmer with Delta Debugging](19-lab-differential-confirmer.md) | Wave 4 | L, 2 to 3 weeks | 04 actor, 06 nonce exposure, 20 triage slice |
| 20 | [Active-Learning Triage Slice](20-active-learning-triage-slice.md) | Wave 1 | M, 1 to 2 weeks | 04 actor, 05 guard proof, 18 router |
| 21 | [Portfolio Optimizer for Slots, Rejection Budget, and Tier Unlock](21-portfolio-optimizer.md) | Wave 2 | M, 1 week | 01 EV scheduler, 18 router, 19 lab confirmation |
| 22 | [Synthetic Mutant and Patch-Pair Calibration Factory](22-mutant-calibration-factory.md) | Wave 2 | M, 1 to 2 weeks | 02 AST cache, 20 labels |

## Guardrails for every plan

- Offline by default, online only through opt-in fetcher with provenance
- Human approves every submission, no auto-submit
- No live site probing, dynamic confirmation is local-lab only
- Unknown is never treated as clean, safe, anonymous, or in scope
- Every kill, park, promotion, and routing decision carries evidence and a receipt
- Do not tune against the held-out 100-plugin evaluation set

---

# 01. Expected-Value Bandit Scheduler

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 to 2 weeks |
| Primary module | `wp_audit_harness/ev_scheduler/` |
| Dependencies | 02 sieve features, 18 payout router, 20 labels |
| Feature flag | `ev_bandit_scheduler` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Rank every plugin and candidate by expected dollars per human minute and stop when marginal EV falls below a threshold.

## 2. Problem

Corpus order is effectively arbitrary, so expensive scanning and human triage are spent on plugins with low payout, low true-positive probability, or high duplicate probability.

**Current evidence:** Phase 1 produced 65 survivors from 10 plugins in about 581 seconds. Survivor count does not predict dollars. Average validated bounty is roughly two hundred dollars, so selection dominates marginal scanner recall.

## 3. Goals

- Compute EV for plugin, class, actor, and candidate before deep analysis
- Learn which plugin archetypes produce validated finds for this operator
- Reserve a controlled exploration slice so the queue does not collapse to one category
- Record every feature, posterior, and decision for later calibration

## 4. Non-goals

- No opaque AI risk score
- No automatic submission
- No scraping beyond approved online fetcher inputs
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit queue build --corpus plugins --budget-minutes 240 --explore 0.10 --out queue.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Feature extractor** | Cheap pre-scan features: log installs, age, last update, entrypoints, sinks, guards, code size, archetype, prior CVE count |
| **Payout model** | Deterministic payout table by program, class, actor, install band, and prerequisite factor from plan 18 |
| **Bandit policy** | Thompson sampling over archetype and class arms with Beta posteriors for true positive and duplicate outcomes |
| **Queue writer** | JSONL queue with EV, EV per human minute, uncertainty, and stop reason |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Feature extractor produces deterministic intermediate evidence.
3. Payout model applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `ev_bandit_scheduler` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **plugin_features** | slug, version, sha256, installs, last_updated, archetype, entrypoint_counts, sink_counts, guard_counts, php_bytes, prior_cve_count |
| **ev_queue_item** | slug, version, predicted_class, predicted_actor, p_true_positive, p_duplicate, expected_payout, predicted_cpu_seconds, predicted_human_minutes, ev, ev_per_human_minute, arm, posterior_alpha, posterior_beta, decision |
| **outcome_label** | candidate_id, slug, disposition, program, payout_actual, duplicate, false_positive, human_minutes, labelled_at |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract cheap features during sieve, never after full Cog 3
2. Predict class and actor distribution from entrypoint and sink co-occurrence
3. Compute payout from plan 18 tables, discounted by prerequisite and duplicate probability
4. Sample true-positive and duplicate rates from arm posteriors
5. Rank by EV per predicted human minute, subject to exploration quota and diversity cap per author and archetype
6. Update posteriors only from human labels and program outcomes, with time-decay for stale arms

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `ev_bandit_scheduler` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Feature extractor, Payout model.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Bandit policy, Queue writer.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Known validated find in a form plugin ranks above a large guarded plugin with no low-privilege entrypoint
- SQL injection candidate at 600 installs outranks an other-class candidate at 600 installs for Wordfence routing
- Stale untouched plugin with many prior CVEs is penalised for duplicate risk
- Exploration quota still surfaces a new archetype with wide posterior

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Validated finds per human hour** | At least 2x folder-order baseline on backtest |
| **Top-100 queue precision** | Measured on labelled candidates, reported with confidence interval |
| **Calibration error** | Predicted true-positive rate within 10 points of observed by decile after 100 labels |
| **Queue build time** | Under 5 minutes for 3156 plugins using sieve features |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Feedback loop starves unexplored categories
- Install count is bucketed and stale, so payout estimates must carry uncertainty
- Public CVE history leaks into backtests if time split is not enforced
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Bandit algorithm** | Thompson sampling, simpler to audit than UCB with non-stationary rewards |
| **Exploration rate** | 10 percent until 100 labels, then 5 percent |
| **Human minute cost** | Operator-set dollars per hour, default explicit in config, never hidden |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `ev_bandit_scheduler`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 02. Zip-Stream Sieve and Global AST Memoization

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 1 |
| Effort | M, 1 to 2 weeks |
| Primary module | `cog1_intake/sieve.py and wp_audit_harness/cache/` |
| Dependencies | None, foundational |
| Feature flag | `zip_stream_sieve_ast_cache` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Reject or queue most plugins in seconds and spend parser CPU only where a paid actor-to-sink combination is plausible.

## 2. Problem

Cog 1 intake consumes most runtime before any security judgement, and identical vendor or framework files are reparsed across thousands of plugins.

**Current evidence:** Cog 1 was 59.4 percent of stage time in the smoke run. At the observed rate the 3156-plugin corpus is about 51 single-thread hours before triage.

## 3. Goals

- Stream ZIP contents without full extraction for the sieve decision
- Cache AST and summaries globally by file SHA-256
- Dedupe vendor and framework files across the corpus
- Preserve provenance: every sieve kill carries token evidence and hashes

## 4. Non-goals

- No lossy kill based on filename alone
- No online fetching in the sieve
- No change to deep pipeline semantics in this plan
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit sieve --corpus plugins --workers 8 --out sieve.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **ZIP streamer** | Reads central directory, streams PHP entries, computes SHA-256 and token hits in one decompression pass |
| **Token matcher** | Aho-Corasick multi-pattern matcher for entrypoints, sinks, guards, state writes, and framework hooks |
| **AST cache** | Content-addressed store keyed by file hash plus parser version plus stub version |
| **Sieve policy** | Deterministic pass, park, or kill rules by paid class and actor plausibility with receipts |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. ZIP streamer produces deterministic intermediate evidence.
3. Token matcher applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `zip_stream_sieve_ast_cache` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **sieve_result** | slug, version, zip_sha256, php_files, php_bytes, entrypoint_hits, sink_hits, guard_hits, decision, kill_reason, token_evidence |
| **ast_cache_entry** | file_sha256, parser_version, stub_version, ast_blob_path, symbol_summary_path, created_at, hit_count |
| **file_occurrence** | file_sha256, slug, version, path, is_vendor, is_test |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. List ZIP entries and reject traversal or symlink entries using existing intake rules
2. Stream each PHP file once: hash, token scan, line count, vendor classification
3. Aggregate entrypoint and sink co-occurrence at plugin and file level
4. Apply sieve policy: deep scan only if a paid class is plausible for some actor
5. On deep scan, load AST by file hash; parse only on cache miss and store atomically
6. Track cache hit rate and invalidate by parser or stub version, never by time

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `zip_stream_sieve_ast_cache` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement ZIP streamer, Token matcher.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement AST cache, Sieve policy.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Plugin with only admin screens and no low-privilege entrypoint is parked with evidence
- Same vendor file in 20 plugins parses once and hits cache 19 times
- Seed vulnerable controls all pass the sieve
- Corrupt ZIP and traversal entry fail closed with receipt

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Median sieve time per plugin** | Under 2 seconds |
| **Corpus sieve wall time** | 3156 plugins under 30 minutes on 8 workers |
| **AST cache hit rate** | Reported by file count and bytes, target above 40 percent after warm cache |
| **Sieve recall on controls** | 100 percent on seed20 and mutant vulnerable twins |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Token co-occurrence may miss dynamic hook or sink names, so unknown patterns pass rather than kill
- Cache poisoning if parser version is not part of the key
- Memory blowup on huge PHP files, requiring streaming caps and quarantine
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Cache store** | SQLite index plus content-addressed blobs, consistent with existing storage ADR |
| **Vendor handling** | Index vendor files for clone and gadget work, skip deep taint by default |
| **Kill strictness** | Park instead of kill when dynamic registration tokens are present |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `zip_stream_sieve_ast_cache`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 03. Fresh-Diff Race Queue

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 week |
| Primary module | `wp_audit_harness/freshness/` |
| Dependencies | 02 sieve, 01 scheduler, online fetcher |
| Feature flag | `fresh_diff_race_queue` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Detect version changes, scan the changed closure first, and reach a candidate hours after release instead of months later.

## 2. Problem

Scanning old untouched plugins competes with every other researcher who already looked, while newly changed code introduces fresh entrypoints and guard regressions.

**Current evidence:** First valid reporter wins duplicates. Duplicate share in public monthly reports is roughly one fifth to one quarter of submissions.

## 3. Goals

- Poll plugin metadata through the opt-in online fetcher only
- AST-diff changed functions and score security-relevant changes
- Trigger on install-threshold crossings and plugin closure
- Feed a race queue into the EV scheduler with age decay

## 4. Non-goals

- No live site probing
- No bypassing WordPress.org rate limits
- No automatic download of premium code without entitlement
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit freshness poll --watchlist corpus.json --out race_queue.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Metadata poller** | Stores slug, version, last updated, installs, closed status, and fetch provenance |
| **Version differ** | File hash diff then AST function diff for changed PHP files |
| **Change scorer** | Scores new nopriv hook, new REST route, guard removal, sink addition, capability change, nonce exposure |
| **Race queue** | Priority items with release timestamp, change evidence, and EV boost decaying by age |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Metadata poller produces deterministic intermediate evidence.
3. Version differ applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `fresh_diff_race_queue` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **plugin_snapshot** | slug, version, installs, last_updated, closed, zip_sha256, fetched_at, source |
| **version_diff** | slug, from_version, to_version, changed_files, added_entrypoints, removed_guards, added_sinks, score, evidence |
| **race_item** | slug, version, released_at, age_hours, diff_score, ev_boost, expires_at |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Poll metadata on a schedule with jitter and cache validators
2. On version change, hash-diff files and AST-diff changed functions only
3. Score security-relevant deltas with deterministic weights
4. Boost EV by diff score multiplied by age decay
5. Expire race items after a configured window and return plugin to normal queue
6. Record closed or below-threshold plugins as ineligible with reason

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `fresh_diff_race_queue` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Metadata poller, Version differ.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Change scorer, Race queue.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- New wp_ajax_nopriv handler in a diff scores above a readme-only release
- Guard removal in an existing handler is detected even if file also reformats
- Plugin crossing 500 installs makes SQL injection and stored XSS newly relevant
- Closed plugin is removed from queue with receipt

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Release to candidate time** | Median under 24 hours for watched corpus |
| **Race queue precision** | Labelled true-positive rate versus normal queue |
| **Poller cost** | Requests per day and cache hit rate reported |
| **Diff recall** | 100 percent on synthetic guard-removal and hook-addition fixtures |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Metadata install buckets lag real installs
- Formatting churn creates noisy diffs unless AST-normalised
- Over-prioritising fresh code may miss old high-install logic bugs, so race queue is a boost not the whole queue
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Poll cadence** | Daily for full corpus, hourly for high-EV watchlist |
| **Diff unit** | Function level, with file level fallback for parse failures |
| **Age decay** | Half-life 7 days, configurable |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `fresh_diff_race_queue`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 04. Actor-Lattice Registration Solver

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 1 |
| Effort | M, 1 to 2 weeks |
| Primary module | `cog3_graph/actor_lattice.py` |
| Dependencies | 02 sieve, 09 summaries for callbacks |
| Feature flag | `actor_lattice_registration_solver` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Compute minimum actor at registration time and kill or reroute everything above subscriber before deep taint.

## 2. Problem

Candidates survive with auth_context unknown, forcing humans to rediscover who can reach each handler and wasting time on contributor-or-higher bugs that do not pay.

**Current evidence:** All 65 smoke survivors had auth_context unknown. Wordfence high-threat and common-and-dangerous scope requires unauthenticated or low-level authenticated attackers.

## 3. Goals

- Model WordPress and framework entrypoint registration semantics
- Resolve dynamic hook names with finite string domains
- Account for include graph, instantiation, and conditional registration
- Emit actor proof or explicit unknown with missing evidence

## 4. Non-goals

- No assumption that unknown means anonymous
- No modelling of every third-party framework in v1
- No live request testing in this plan
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit actors --plugin-dir plugin --out actors.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Registration extractor** | Finds add_action, add_filter, register_rest_route, shortcode, block, widget, cron, and admin_post registrations |
| **Include and instantiation graph** | Determines whether registration code is reachable from plugin bootstrap and under which conditions |
| **String domain resolver** | Resolves hook names from literals, concatenation, constants, and finite sprintf patterns |
| **Actor assigner** | Maps registration type and permission callback to minimum actor lattice value |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Registration extractor produces deterministic intermediate evidence.
3. Include and instantiation graph applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `actor_lattice_registration_solver` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **entrypoint** | entrypoint_id, slug, kind, hook_name, callback, file, line, condition, permission_callback, min_actor, actor_proof, unknown_reason |
| **registration_condition** | entrypoint_id, condition_expr, default_value, actor_effect |
| **callback_ref** | entrypoint_id, class_name, method, function, closure_id, resolved |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract registrations with AST node ranges for correct lines
2. Resolve callback identity including array callables, closures, and class methods
3. Walk bootstrap include graph and mark unreachable or conditional registrations
4. Resolve hook name string domain; dynamic unknown stays unknown
5. Assign actor: nopriv and public REST are anonymous, ajax and admin_post are authenticated with capability still to prove, shortcode depends on render context
6. Propagate actor through hook-mediated calls using plan 09 summaries

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `actor_lattice_registration_solver` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Registration extractor, Include and instantiation graph.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement String domain resolver, Actor assigner.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- wp_ajax_nopriv handler is anonymous, wp_ajax handler is at least authenticated
- REST route with permission_callback __return_true is anonymous, missing callback is flagged distinctly
- Registration inside is_admin and a feature flag carries condition evidence
- Dynamic hook built from a finite action list resolves to each concrete hook

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Unknown actor rate** | Under 10 percent of survivors, from 100 percent baseline |
| **Actor accuracy** | At least 95 percent on labelled entrypoint fixture set |
| **Early kill rate** | Contributor-or-higher candidates killed before Cog 4 with receipt |
| **Line attribution** | Entrypoint line exact on fixture set |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Framework entrypoints differ by version
- Shortcode actor depends on where the shortcode is rendered
- Conditional registration defaults may require plan 07 prerequisite solving
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Framework order** | WordPress core first, then commerce and page-builder patterns by corpus frequency |
| **Unknown handling** | EV penalty and triage flag, never silent anonymous |
| **Customer role** | Treat as low-level authenticated equivalent to subscriber for routing |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `actor_lattice_registration_solver`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 05. Guard-Dominance and Ineffective-Guard Prover

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 1 |
| Effort | M to L, 2 weeks |
| Primary module | `cog4_gates/guard_prover/` |
| Dependencies | 04 actor lattice, 09 caller summaries |
| Feature flag | `guard_dominance_prover` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Prove a guard actually protects the sink, or produce the bypassing path, so humans stop rereading whole handlers.

## 2. Problem

Guard tokens near a sink both kill real bugs and fail to kill guarded code, because dominance, termination, and return-value use are not modelled.

**Current evidence:** 15 of 65 smoke survivors had a guard token within 40 lines, including capability checks that may or may not dominate the sink.

## 3. Goals

- Build CFG with dominators and post-dominators per function
- Model terminating versus boolean guard functions exactly
- Detect ignored return values, dead guards, late guards, and wrong capabilities
- Emit proof or counterexample path as a receipt

## 4. Non-goals

- No full symbolic execution of PHP
- No treating nonce presence as authorization
- No killing on guard token proximity
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit guard-proof --candidate candidate.json --out proof.json
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **CFG builder** | Basic blocks, branch conditions, early returns, throws, and terminating calls |
| **Guard semantics table** | Capability, nonce, ownership, and allowlist guards with termination and actor effect |
| **Path solver** | Checks sink reachability under guard-false and guard-ignored conditions |
| **Proof writer** | Dominance proof or counterexample path with file and line evidence |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. CFG builder produces deterministic intermediate evidence.
3. Guard semantics table applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `guard_dominance_prover` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **guard_site** | guard_id, kind, expr, file, line, terminating, return_used, capability, nonce_action |
| **guard_proof** | candidate_id, verdict, dominating_guards, ineffective_guards, counterexample_path, closure_complete |
| **cfg_block** | function_id, block_id, start_line, end_line, successors, condition |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Build CFG from AST, not statement splitting
2. Identify guard sites and whether return value controls flow
3. Mark terminating calls: exit, die, wp_die, wp_send_json_error, check_admin_referer failure path
4. Compute dominators and test whether every path to sink passes a sufficient guard
5. For compound conditions, solve boolean path conditions for a sink-reaching assignment
6. Combine caller guards from summaries before verdict

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `guard_dominance_prover` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement CFG builder, Guard semantics table.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Path solver, Proof writer.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- if not current_user_can then exit dominates sink and kills
- current_user_can called as a statement with ignored return does not kill
- wp_verify_nonce ignored does not kill, check_admin_referer does terminate
- Guard after sink and guard in dead branch do not kill
- Compound empty parameter OR not capability condition is solved correctly

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Guarded survivor reduction** | At least 80 percent of token-guarded false survivors killed |
| **False kill rate** | Zero on seed true positives and mutant vulnerable twins |
| **Proof completeness** | Every kill and survivor carries proof or counterexample |
| **Runtime** | Under 1 second per candidate after AST cache warm |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Helper guard functions need summaries or they become unknown
- Exception and filter based control flow can hide termination
- Capability sufficiency depends on actor and object ownership, not name alone
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Solver** | Boolean path solving first, Z3 only for ambiguous survivors |
| **Unknown helper guard** | Survive with uncertainty penalty, do not kill |
| **Capability table** | Versioned WordPress role and capability model |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `guard_dominance_prover`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 06. Nonce-Exposure Graph

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | M, 1 week |
| Primary module | `cog4_gates/nonce_exposure.py` |
| Dependencies | 04 actor lattice, 05 guard prover |
| Feature flag | `nonce_exposure_graph` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Convert nonce-dominated maybes into either a clean kill or a high-confidence missing-authorization candidate.

## 2. Problem

Nonce checks are treated as authorization even when low-privilege or anonymous users can obtain the same nonce.

**Current evidence:** Prior audit work repeatedly produced nonce-dominated candidates requiring manual mint-site analysis.

## 3. Goals

- Pair mint and verify sites by abstract nonce action
- Compute minimum actor who can obtain each nonce
- Distinguish CSRF protection from authorization
- Resolve dynamic nonce action strings where finite

## 4. Non-goals

- No nonce brute-force modelling
- No treating REST cookie nonce as capability proof
- No live nonce harvesting
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit nonce-graph --plugin-dir plugin --out nonce_graph.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Mint extractor** | wp_create_nonce, wp_nonce_field, wp_nonce_url, localized scripts, REST nonce exposure |
| **Verify extractor** | wp_verify_nonce, check_ajax_referer, check_admin_referer with action and termination |
| **Exposure reachability** | Actor reachability of mint page, shortcode, form, script, or endpoint |
| **Pairing engine** | Abstract string matching of nonce actions with confidence |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Mint extractor produces deterministic intermediate evidence.
3. Verify extractor applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `nonce_exposure_graph` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **nonce_mint** | mint_id, action_domain, file, line, exposure_kind, min_actor, evidence |
| **nonce_verify** | verify_id, action_domain, file, line, terminating, handler_id |
| **nonce_pair** | mint_id, verify_id, action_match, mint_min_actor, verdict |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract mint and verify sites with action string domains
2. Compute actor who can reach each mint site using plan 04
3. Pair sites whose action domains intersect
4. If mint actor is at or below attacker actor, nonce does not authorize
5. If mint is admin-only and verify terminates, nonce contributes to guard proof
6. Unknown exposure stays unknown and penalises EV

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `nonce_exposure_graph` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Mint extractor, Verify extractor.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Exposure reachability, Pairing engine.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Nonce printed in a public shortcode and verified in nopriv AJAX is exposed
- Nonce only on an admin settings page protects an admin-post action
- Localized script nonce on a subscriber page exposes the action to subscribers
- Dynamic action with finite suffix list pairs correctly

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Nonce candidate resolution** | At least 80 percent labelled exposed, not exposed, or unknown with reason |
| **False kill rate** | Zero exposed fixtures killed as protected |
| **Manual minutes saved** | Measured in triage slice A/B review |
| **Pairing precision** | At least 95 percent on labelled mint and verify fixtures |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Nonce may be exposed by another plugin or theme, outside closure
- Action strings built from user input cannot be paired safely
- Nonce lifetime and session binding affect exploitability but not authorization logic
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Cross-plugin exposure** | Flag as unknown unless corpus graph proves mint site |
| **REST nonce** | Model as authentication adjunct, not capability |
| **Unknown exposure** | Survive with penalty, require lab or manual mint search |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `nonce_exposure_graph`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 07. Closure-Completeness and Prerequisite Solver

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 week |
| Primary module | `cog5_agent/closure.py` |
| Dependencies | 04 actor, 05 guard, 09 summaries |
| Feature flag | `closure_completeness_prerequisite_solver` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Price prerequisites and uncertainty before submission, and require a completeness certificate for high-confidence reports.

## 2. Problem

A candidate may be dead code, behind a disabled feature, dependent on another plugin, or protected in an unresolved caller, leading to rejected reports.

**Current evidence:** Mock triage correctly refuses to claim reachability, but the queue does not quantify what is missing.

## 3. Goals

- Compute resolved percentage of call, include, hook, and callback closure
- Solve feature-flag and option defaults that gate registration or sink
- Detect dependency, multisite, and version prerequisites
- Emit negative-evidence certificate: searched closure, no sufficient guard found

## 4. Non-goals

- No guessing defaults that cannot be resolved
- No treating unresolved dynamic calls as safe
- No environment-specific server assumptions without evidence
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit closure --candidate candidate.json --out closure.json
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Closure walker** | Callers, callees, includes, hooks, callbacks, and framework dispatch |
| **Default solver** | get_option defaults, constants, settings registration, feature flags |
| **Prerequisite classifier** | Default-on, opt-in, admin-configured, dependency-required, multisite-only |
| **Certificate writer** | Resolved and unresolved edges with payout discount factor |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Closure walker produces deterministic intermediate evidence.
3. Default solver applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `closure_completeness_prerequisite_solver` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **closure_report** | candidate_id, resolved_edges, unresolved_edges, completeness, unresolved_reasons, prerequisite_class, payout_factor |
| **prerequisite** | candidate_id, kind, expr, default_value, evidence, payout_effect |
| **unresolved_edge** | candidate_id, kind, file, line, expr, reason |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Walk closure from entrypoint to sink and from sink to all callers
2. Resolve dynamic calls through summaries and finite string domains
3. Solve option and constant defaults on registration and sink paths
4. Classify prerequisites and assign payout factor
5. Require completeness threshold or lab confirmation for submission gate
6. Feed uncertainty into EV and triage slice

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `closure_completeness_prerequisite_solver` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Closure walker, Default solver.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Prerequisite classifier, Certificate writer.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Feature default off downgrades candidate and shows setting evidence
- Unresolved variable function lowers completeness and blocks auto-ready status
- Dependency plugin check is recorded as prerequisite
- Complete closure with no guard produces negative-evidence certificate

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Submission-ready precision** | Higher labelled precision for certificate-complete candidates |
| **Unknown reduction** | Median completeness reported per survivor |
| **Prerequisite accuracy** | At least 90 percent on labelled fixtures |
| **Rejected report rate** | Downward trend after gate adoption |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Defaults may be changed by filters or multisite options
- Closure can explode through framework hooks without depth limits
- Completeness percentage can be gamed by trivial edges, so weight by security relevance
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Ready threshold** | 95 percent security-weighted completeness or lab confirmation |
| **Payout factor** | Default-on 1.0, opt-in discounted, unusual configuration heavily discounted |
| **Depth limit** | Configurable with unresolved remainder explicitly counted |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `closure_completeness_prerequisite_solver`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 08. Sanitizer-Context Lattice and Value-Domain Solver

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | L, 2 to 3 weeks |
| Primary module | `cog4_gates/value_domain/` |
| Dependencies | 05 guard prover, 12 file model, 13 SQL context |
| Feature flag | `sanitizer_context_value_domain` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Prove the attacker can still reach the exact paid value, such as php extension, administrator role, or unquoted SQL fragment.

## 2. Problem

Boolean taint treats every sanitizer as either perfect or useless, missing context mismatches and killing values that can still reach a paid state.

**Current evidence:** Existing gates handle specific sanitizers, but esc_html, sanitize_text_field, in_array, preg_match, and basename have context-dependent effects.

## 3. Goals

- Model sanitizers as transfer functions per sink context
- Track enum, interval, regex, prefix, suffix, and length domains
- Solve reachability of dangerous target values
- Explain which sanitizer failed for which context

## 4. Non-goals

- No general PHP symbolic execution
- No claiming XSS from escaped output without context proof
- No solver calls on every candidate, only survivors
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit value-domain --candidate candidate.json --target extension=php
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Context lattice** | HTML body, attribute, JavaScript, URL, SQL value, SQL identifier, path, option key, header, serialized |
| **Transfer functions** | WordPress escaping and sanitizing functions with per-context effect |
| **Domain tracker** | Enum sets, integer intervals, regex languages, string affixes, length bounds |
| **Target solver** | Automata or Z3 check for dangerous value reachability |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Context lattice produces deterministic intermediate evidence.
3. Transfer functions applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `sanitizer_context_value_domain` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **value_domain** | candidate_id, variable, context, domain_kind, values, interval, regex, prefix, suffix, sanitizers_applied |
| **sanitizer_effect** | function, context, effect, evidence_version |
| **domain_verdict** | candidate_id, target, reachable, witness_class, proof, unknown_reason |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Propagate domains along source-to-sink path
2. Apply sanitizer transfer function for the specific sink context
3. Intersect allowlists with strictness and type semantics
4. Check target reachability with automata for regex and enum, Z3 for arithmetic and string constraints
5. Return reachable, unreachable, or unknown with witness class, never a payload for live use
6. Feed verdict into gate receipt and EV

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `sanitizer_context_value_domain` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Context lattice, Transfer functions.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Domain tracker, Target solver.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- esc_html before SQL interpolation does not kill SQL injection
- Strict in_array allowlist kills option-key control, loose in_array does not always
- Anchored preg_match kills traversal, unanchored does not
- absint kills negative and string SQL fragment but not authorised object selection

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **False survivor reduction** | Measured on labelled sanitizer fixtures |
| **False kill rate** | Zero on vulnerable mutant twins |
| **Solver time** | Under 2 seconds per survivor, timeout becomes unknown |
| **Context accuracy** | At least 95 percent on sanitizer fixture matrix |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- WordPress sanitizer semantics change by version and filter
- Regex language inclusion can be expensive
- Witness generation must stay abstract and lab-only
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Solver** | Automata and interval logic first, Z3 for survivors only |
| **Unknown domain** | Survive with penalty |
| **Sanitizer table** | Versioned and fixture-tested against WordPress stubs |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `sanitizer_context_value_domain`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 09. Hook-Mediated Interprocedural Summaries

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | L, 2 to 3 weeks |
| Primary module | `cog3_graph/summaries/` |
| Dependencies | 02 AST cache, 04 actor lattice |
| Feature flag | `hook_mediated_summaries` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Find deeper, less crowded bugs and reuse summaries across the corpus so depth does not destroy throughput.

## 2. Problem

One-level helper resolution misses bugs where a low-privilege request travels through hooks, callbacks, and framework dispatch to a sink several hops away.

**Current evidence:** Current static work resolves entrypoints and one-level helpers well, but WordPress architecture is hook-mediated by design.

## 3. Goals

- Compute function summaries for taint, key control, guard effect, sanitizer effect, state write, and return value
- Resolve do_action and apply_filters dispatch to registered callbacks
- Handle variable functions, call_user_func, traits, inheritance, and magic methods where finite
- Cache summaries by file hash and stub version

## 4. Non-goals

- No whole-program points-to analysis for all PHP
- No infinite recursion through framework hooks
- No treating filter return as automatically safe or tainted
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit summaries build --plugin-dir plugin --out summaries.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Summary extractor** | Per-function source, sink, guard, sanitizer, state, and return effects |
| **Hook dispatch graph** | Action and filter registrations matched to firing sites with argument mapping |
| **Fixpoint engine** | SCC iteration until summaries stabilise or depth budget is hit |
| **Summary cache** | Content-addressed reuse across plugins |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Summary extractor produces deterministic intermediate evidence.
3. Hook dispatch graph applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `hook_mediated_summaries` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **function_summary** | function_id, file_sha256, param_effects, sink_effects, guard_effect, sanitizer_effect, state_writes, return_taint, completeness |
| **hook_edge** | hook_name, firing_file, firing_line, callback, argument_map, priority |
| **call_edge** | caller, callee, kind, resolved, file, line |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract summaries bottom-up from leaves
2. Build hook registration and firing graph with string domains
3. Map arguments across hook dispatch
4. Iterate SCCs to fixpoint with widening for recursive taint
5. Attach actor and guard context at entrypoint, not inside summary
6. Cache and reuse summaries; invalidate by parser, stub, or summary schema version

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `hook_mediated_summaries` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Summary extractor, Hook dispatch graph.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Fixpoint engine, Summary cache.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- AJAX handler fires custom action whose callback updates an option
- apply_filters default is safe but callback return is attacker-controlled through another path
- Trait method and inherited method resolve to concrete sink
- Recursive helper terminates with widened summary and completeness note

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Path depth found** | Median and max entrypoint-to-sink hops on labelled finds |
| **Recall on deep mutants** | At least 90 percent on multi-hop mutant fixtures |
| **Summary cache hit rate** | Reported across corpus |
| **Runtime overhead** | Under 2x sieve-passing plugin scan time |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Hook names built dynamically create unresolved edges
- Framework callbacks can explode graph size
- Summary unsoundness can create false kills, so guard summaries require proof
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Context sensitivity** | Actor and guard context at path level, summaries context-free |
| **Depth budget** | Configurable, unresolved remainder counted in plan 07 |
| **Filter semantics** | Default value and callback returns modelled separately |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `hook_mediated_summaries`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 10. Mass-Assignment and Key-Control Detector

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | M, 1 week |
| Primary module | `cog4_gates/mass_assignment.py` |
| Dependencies | 04 actor, 08 value domain |
| Feature flag | `mass_assignment_key_control` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Find privilege escalation and arbitrary option update hidden behind apparently sanitized values.

## 2. Problem

Sink-focused taint misses bugs where the attacker controls array keys passed to user, post, option, meta, or database update functions.

**Current evidence:** Arbitrary option and user-meta key control already required special pricing gates, indicating this pattern is both valuable and easy to misclassify.

## 3. Goals

- Track key domain separately from value domain
- Model dangerous keys for users, posts, options, meta, and database columns
- Detect extract, parse_str, variable variables, and foreach update loops
- Recognise unset and allowlist reconstruction as kills

## 4. Non-goals

- No flagging every array pass-through without dangerous-key reachability
- No assuming sanitized values make keys safe
- No business-logic-only findings without security impact
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit scan --scan-mode mass-assignment --plugin-dir plugin
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Array provenance tracker** | Sources, merges, unset operations, allowlist rebuilds, and key transformations |
| **Dangerous-key registry** | Role, password, author, status, type, option name, meta key, column names by sink |
| **Sink models** | User, post, option, meta, transient, and wpdb update functions |
| **Key-domain solver** | Finite key set or attacker-controlled open set with constraints |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Array provenance tracker produces deterministic intermediate evidence.
3. Dangerous-key registry applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `mass_assignment_key_control` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **array_flow** | candidate_id, source, transformations, key_domain, value_domain, sink, dangerous_keys_reachable |
| **dangerous_key** | sink, key, impact_class, required_value_domain |
| **mass_assignment_candidate** | candidate_id, actor, sink, key_control, value_control, allowlist_evidence, verdict |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Track array construction from superglobals, REST params, JSON, and parse_str
2. Apply unset, array_intersect_key, and allowlist rebuild as key-domain restrictions
3. Intersect reachable keys with dangerous-key registry for the sink
4. Check whether dangerous key also needs a controlled value, such as administrator role
5. Kill only when key domain is provably safe or dangerous keys are removed on every path
6. Emit candidate with key and value control separately

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `mass_assignment_key_control` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Array provenance tracker, Dangerous-key registry.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Sink models, Key-domain solver.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- $_POST passed to user update with role key reachable is privilege escalation candidate
- unset role before update kills that key but not necessarily other dangerous keys
- foreach $_POST update_option is arbitrary option candidate
- Allowlist rebuild with fixed keys kills mass assignment

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Precision on fixtures** | At least 90 percent |
| **Recall on mutants** | At least 90 percent on key-control mutants |
| **Human decision time** | Key and value control shown separately in triage slice |
| **False kill rate** | Zero on vulnerable twins |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Framework model fillable lists may restrict keys outside plugin code
- Dangerous key impact depends on value domain and existing object
- Some array sinks are intentional settings saves protected by capability and nonce exposure analysis
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Registry source** | Hand-curated, versioned, fixture-tested dangerous keys |
| **Open key domain** | Treat as reachable unless constraint proof exists |
| **Routing** | Privilege escalation and option update priced as high threat where actor qualifies |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `mass_assignment_key_control`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 11. Type-Juggling Comparison Oracle

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | S, 3 to 5 days |
| Primary module | `cog4_gates/type_juggling.py` |
| Dependencies | 04 actor, 08 value domain |
| Feature flag | `type_juggling_comparison_oracle` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Hunt a small, precise class of high-value logic bugs with low triage cost.

## 2. Problem

Authentication and token checks using loose comparison can be bypassed by type variation, but sink scanners do not look for comparison semantics.

**Current evidence:** Authentication bypass to admin is high threat, while comparison bugs are narrow and less crowded than upload or SQL patterns.

## 3. Goals

- Find comparisons between attacker-controlled values and secrets or authorization flags
- Model PHP loose comparison, switch, in_array, strcmp, and hash comparison semantics
- Separate strict and timing-safe comparisons as kills
- Require actor and secret context before candidate creation

## 4. Non-goals

- No generic loose-comparison linting
- No brute-force or timing attack claims without evidence
- No live token testing
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit scan --scan-mode type-juggling --plugin-dir plugin
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Comparison extractor** | Equality, switch, in_array, strcmp family, hash_equals, empty and isset checks |
| **Secret classifier** | Token, hash, reset key, API key, role, capability, ownership ID |
| **PHP semantics table** | Version-aware type juggling outcomes by operand domain |
| **Candidate scorer** | Actor, secret sensitivity, and bypass domain plausibility |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Comparison extractor produces deterministic intermediate evidence.
3. Secret classifier applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `type_juggling_comparison_oracle` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **comparison_site** | file, line, operator, left_domain, right_domain, secret_kind, strict, return_used |
| **juggling_candidate** | candidate_id, actor, comparison_site, bypass_domain_class, verdict, evidence |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract comparisons and operand provenance
2. Classify whether one side is secret or authorization-bearing
3. Apply PHP semantics to operand domains: string, int, bool, null, array, JSON types
4. Kill strict comparison and hash_equals with correct argument handling
5. Survive only where attacker domain can produce a bypass class
6. Confirm in local lab with benign wrong-token variants if promoted

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `type_juggling_comparison_oracle` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Comparison extractor, Secret classifier.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement PHP semantics table, Candidate scorer.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Loose token comparison against stored hash survives for review
- hash_equals kills the candidate
- strcmp with array input path is flagged where return is compared loosely
- Strict in_array role check kills, loose in_array is reviewed

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Fixture precision** | At least 90 percent |
| **Candidate volume** | Low volume per 100 plugins, reported explicitly |
| **Lab confirmation rate** | Share of promoted candidates confirmed locally |
| **False kill rate** | Zero on juggling mutants |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Operand types may be constrained upstream by casting or validation
- PHP version differences change semantics
- Secret may be low entropy or intentionally public
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **PHP versions** | Model 8.x first, flag version-sensitive cases |
| **Timing claims** | Out of scope unless hash_equals absence is the only issue, then park |
| **Lab use** | Benign wrong-token differential only |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `type_juggling_comparison_oracle`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 12. Upload-Executability and Path-Normalization Model

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 to 2 weeks |
| Primary module | `cog4_gates/file_model/` |
| Dependencies | 04 actor, 08 value domain |
| Feature flag | `upload_executability_path_model` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Promote only executable or sensitive-file outcomes to high-threat pricing and kill limited uploads early.

## 2. Problem

File upload, read, and deletion candidates are mispriced when extension, MIME, destination, predictability, and path normalization are not modelled together.

**Current evidence:** Limited file upload is out of scope for Wordfence, while arbitrary PHP upload, read, and deletion are high threat.

## 3. Goals

- Model filename, extension, MIME source, destination, and URL predictability
- Model archive extraction and stream wrappers
- Prove or refute path traversal after normalization
- Classify limited upload separately from PHP upload

## 4. Non-goals

- No server misconfiguration assumptions without evidence
- No double-extension or SVG claims that programs routinely reject
- No live upload testing outside local lab
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit scan --scan-mode file-ops --plugin-dir plugin
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Upload flow tracker** | $_FILES fields, validation, renaming, destination, and return URL |
| **Extension and MIME model** | Allowlist, blocklist, wp_check_filetype, finfo, attacker-supplied type |
| **Path algebra** | Concatenation, decoding, basename, realpath containment, wrappers, traversal segments |
| **Server handler table** | Common PHP handler outcomes by extension and destination |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Upload flow tracker produces deterministic intermediate evidence.
3. Extension and MIME model applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `upload_executability_path_model` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **file_candidate** | candidate_id, actor, operation, filename_domain, extension_domain, mime_source, destination, predictable_url, verdict |
| **path_domain** | candidate_id, prefix, attacker_segments, normalization, containment_proof |
| **upload_validation** | candidate_id, check_kind, strictness, return_used, bypass_class |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Track filename and extension domains separately
2. Determine whether MIME check uses attacker-supplied type or server inspection
3. Resolve destination directory and whether it is web accessible or predictable
4. Apply path normalization and containment proof for read and delete
5. Model zip entry names for extraction traversal
6. Classify as PHP upload, limited upload, arbitrary read, arbitrary delete, or unknown

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `upload_executability_path_model` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Upload flow tracker, Extension and MIME model.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Path algebra, Server handler table.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Attacker extension with attacker MIME check survives as PHP upload candidate
- wp_check_filetype allowlist with enforced return kills PHP extension
- basename kills traversal but not arbitrary filename inside a sensitive directory
- Zip entry traversal survives where extraction does not contain entries

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Class promotion accuracy** | At least 90 percent on labelled file fixtures |
| **Limited upload kill rate** | Measured without killing PHP upload mutants |
| **Unknown destination rate** | Reported and penalised in EV |
| **Lab confirmation rate** | For promoted file candidates |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Server configuration determines executability in edge cases
- Destination may be outside web root but later included or served
- Filename predictability may depend on random generation quality
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Server model** | Common Apache and Nginx PHP setups, unknown becomes uncertainty |
| **SVG and double extension** | Park unless chain to paid impact is proved |
| **Random filename** | Predictability scored separately from extension control |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `upload_executability_path_model`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 13. SQL Query-Context Solver

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 week |
| Primary module | `cog4_gates/sql_context/` |
| Dependencies | 08 value domain, 14 second-order state |
| Feature flag | `sql_query_context_solver` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Scan SQL injection aggressively in the 500+ band while killing correctly prepared queries with proof.

## 2. Problem

Prepare and escaping tokens hide whether attacker data lands in a quoted value, identifier, list, ordering clause, or second-order query.

**Current evidence:** SQL injection is common-and-dangerous at 500+ installs, so this class remains payable in bands where many other classes are not.

## 3. Goals

- Parse query templates and placeholder positions
- Classify attacker fragments by SQL context
- Detect quoted placeholders, identifier interpolation, IN-list and ORDER BY injection
- Model wpdb insert, update, and key control

## 4. Non-goals

- No database exploitation or data extraction
- No claiming injection from esc_sql alone without context
- No support for every custom query builder in v1
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit scan --scan-mode database --plugin-dir plugin
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Query template parser** | String concatenation, sprintf, prepare placeholders, and fragment provenance |
| **Context classifier** | Quoted value, unquoted value, identifier, table, list, order, limit, like pattern |
| **wpdb sink models** | query, get_results, get_var, insert, update, delete, replace |
| **Prepare validator** | Placeholder type, quoting, count, and return-value use |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Query template parser produces deterministic intermediate evidence.
3. Context classifier applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `sql_query_context_solver` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **sql_candidate** | candidate_id, actor, sink, query_template, attacker_fragments, contexts, prepare_evidence, verdict |
| **query_fragment** | candidate_id, source, context, sanitizers, placeholder_type, quoted |
| **wpdb_array_flow** | candidate_id, operation, key_domain, value_domain, table_domain |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Reconstruct query template from concatenation and sprintf
2. Map prepare placeholders to arguments and check quoting and type
3. Classify each attacker fragment by SQL context
4. Apply sanitizer transfer only where context matches
5. Check wpdb array key and table control separately
6. Survive only where attacker fragment can alter query structure

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `sql_query_context_solver` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Query template parser, Context classifier.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement wpdb sink models, Prepare validator.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Quoted %s placeholder misuse is flagged
- %i identifier placeholder with allowlist kills identifier injection
- ORDER BY from request without allowlist survives
- Correct prepare with %d and used return value kills

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Fixture precision** | At least 90 percent |
| **Recall on SQL mutants** | At least 90 percent |
| **Candidate volume by install band** | Reported for 500+ routing |
| **False kill rate** | Zero on vulnerable twins |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Custom query builders hide template construction
- Second-order values require state-flow evidence
- Database charset and quoting edge cases need conservative unknown handling
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Parser scope** | wpdb and common concatenation patterns first |
| **esc_sql** | Context-dependent, never a universal kill |
| **Blind versus union** | Not required for candidate creation, impact priced by actor and installs |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `sql_query_context_solver`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 14. Second-Order State-Flow and Read-Context Mismatch

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | L, 2 to 3 weeks |
| Primary module | `cog3_graph/state_flow/` |
| Dependencies | 09 summaries, 08 value domain, 13 SQL context |
| Feature flag | `second_order_state_flow` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Create candidates only where a low-privilege writer reaches a high-impact reader context.

## 2. Problem

Stored bugs are missed or overclaimed because writer actor, storage container, reader actor, and read context are analysed separately.

**Current evidence:** Stored XSS and SQL injection are payable classes, and option poisoning can become privilege escalation, but only when the reader trusts the stored value.

## 3. Goals

- Build container graph for options, meta, transients, cookies, files, and custom tables
- Record writer and reader actor, sanitizer, escaping, and key domain
- Detect read-context mismatch for HTML, SQL, unserialize, file path, and security options
- Include cross-plugin key collisions

## 4. Non-goals

- No assuming every stored value is later output
- No cross-site or multisite claims without evidence
- No treating admin-entered settings as attacker-controlled
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit state-flow --plugin-dir plugin --out state_flow.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Container extractor** | Option, meta, transient, cookie, file, and table reads and writes |
| **Key resolver** | Literal and finite-domain container keys |
| **Reader context classifier** | HTML, attribute, JavaScript, SQL, unserialize, include, security decision |
| **Mismatch engine** | Writer sanitizer versus reader context and actor boundary crossing |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Container extractor produces deterministic intermediate evidence.
3. Key resolver applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `second_order_state_flow` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **state_write** | write_id, container, key_domain, actor, source, sanitizers, file, line |
| **state_read** | read_id, container, key_domain, actor, context, escaping, file, line |
| **state_flow_candidate** | candidate_id, write_id, read_id, boundary_crossing, impact_class, verdict |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract writes and reads with key domains
2. Match writes to reads by container and key intersection
3. Propagate value domain through storage without assuming sanitization persists correctly
4. Classify reader context and actor
5. Survive only on privilege-boundary crossing plus context mismatch or security-option trust
6. Link to chain synthesizer when stored value enables a higher impact

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `second_order_state_flow` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Container extractor, Key resolver.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Reader context classifier, Mismatch engine.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Subscriber writes profile field rendered unescaped to admin is stored XSS candidate
- Stored value escaped on read kills XSS but may survive for SQL context
- Low-privilege option write to registration setting links to chain candidate
- Admin-only writer to admin reader does not cross boundary

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Writer-reader pair precision** | At least 85 percent on labelled fixtures |
| **Stored candidate precision** | Measured after human labels |
| **Cross-plugin collisions found** | Reported separately from same-plugin flows |
| **Runtime** | Corpus state index built incrementally from summaries |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Container keys built dynamically create false matches
- Object cache and transients may expire before read
- Reader may be in theme or another plugin outside closure
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Containers v1** | Options, user meta, post meta, transients first |
| **Cross-plugin** | Index keys corpus-wide, candidate only with reader evidence |
| **Expiry** | Transient lifetime recorded as prerequisite factor |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `second_order_state_flow`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 15. Chain-to-Compromise Synthesizer

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | L, 2 weeks |
| Primary module | `cog5_agent/chain_synth/` |
| Dependencies | 10 mass assignment, 12 file model, 14 state flow |
| Feature flag | `chain_to_compromise_synthesizer` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Search for the shortest proved path from candidate primitives to administrator, RCE, or full compromise and report the chain once at higher value.

## 2. Problem

Low-priced primitives are submitted separately or discarded even when the same plugin contains a path to administrator or code execution.

**Current evidence:** Programs pay for impact and full site compromise. A primitive that writes a security option or deletes a critical file is not priced correctly in isolation.

## 3. Goals

- Represent candidate capabilities as graph nodes
- Encode WordPress semantic edges from primitive to impact
- Include unserialize gadget reachability
- Require each chain step to carry actor, prerequisite, and evidence

## 4. Non-goals

- No speculative chains requiring an unrelated vulnerability
- No submitting the same primitive separately to inflate count
- No exploit payload construction for live sites
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit chains --candidates survivors.jsonl --out chains.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Capability graph** | Nodes for option write, user create, file upload, file read, file delete, stored script, email change, meta write |
| **Semantic edge registry** | WordPress core and common plugin impact transitions with prerequisites |
| **Gadget solver** | Magic method graph from unserialize to property control, file operation, or call |
| **Chain ranker** | Shortest path by steps, uncertainty, actor, and expected payout |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Capability graph produces deterministic intermediate evidence.
3. Semantic edge registry applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `chain_to_compromise_synthesizer` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **capability** | capability_id, candidate_id, kind, target_domain, value_domain, actor, prerequisites |
| **chain** | chain_id, steps, final_impact, actor, uncertainty, expected_payout, evidence |
| **gadget_path** | candidate_id, entry_magic_method, steps, final_sink, property_control |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Convert survivors into capability nodes with target and value domains
2. Add semantic edges only where target and value domains satisfy the transition
3. Search shortest path to administrator, RCE, or full compromise
4. Penalise uncertainty and prerequisites at each step
5. For unserialize, traverse magic methods and property control to a final sink
6. Output one chain candidate and suppress duplicate primitive submission

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `chain_to_compromise_synthesizer` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Capability graph, Semantic edge registry.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Gadget solver, Chain ranker.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Registration option write plus default role write chains to administrator creation
- PHP upload capability chains directly to RCE pricing
- File deletion of a critical configuration file is flagged only with reinstall prerequisites
- Unserialize without gadget does not chain, with file-delete gadget it does

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Chain precision** | Human-labelled share of chains judged valid |
| **Payout uplift** | Expected payout of chain versus best primitive |
| **Speculative chain rate** | Chains rejected for missing prerequisite |
| **Gadget fixture accuracy** | At least 90 percent on gadget fixtures |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Semantic edges may depend on site configuration
- Chain steps may require different actors or settings
- Overclaiming impact damages credibility and rejection rate
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Edge registry** | Hand-curated, versioned, each edge fixture-tested |
| **Uncertainty** | Multiplicative penalty, shown in triage slice |
| **Primitive suppression** | Chain replaces primitive in portfolio unless router says otherwise |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `chain_to_compromise_synthesizer`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 16. Differential Sibling-Handler Asymmetry

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | M, 1 week |
| Primary module | `cog5_agent/sibling_diff/` |
| Dependencies | 04 actor, 05 guard, 09 summaries |
| Feature flag | `sibling_handler_asymmetry` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Surface high true-positive candidates and give triagers a side-by-side proof that reduces validation time.

## 2. Problem

Handlers that perform the same operation often have inconsistent guards, but candidate-by-candidate review hides the comparison that proves intent.

**Current evidence:** CRUD and AJAX versus REST twins are common in WordPress plugins. The protected sibling is evidence the unprotected one is a bug, not intended behaviour.

## 3. Goals

- Cluster handlers by operation, sink, and normalized AST
- Compare actor, guard, nonce, ownership, and sanitizer sets
- Flag outlier handlers missing protections present in siblings
- Handle same sink reached from guarded and unguarded callers

## 4. Non-goals

- No assuming every asymmetry is a vulnerability
- No clustering by name alone
- No killing a sink globally because one caller is guarded
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit siblings --plugin-dir plugin --out siblings.jsonl
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Handler clusterer** | Normalized AST, sink set, resource type, and operation similarity |
| **Protection comparator** | Actor, capability, nonce exposure, ownership, sanitizer differences |
| **Outlier scorer** | Missing protection weighted by sibling consensus and sink impact |
| **Evidence renderer** | Side-by-side handler summary for triage slice |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Handler clusterer produces deterministic intermediate evidence.
3. Protection comparator applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `sibling_handler_asymmetry` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **handler_cluster** | cluster_id, handler_ids, operation, sink_set, similarity |
| **sibling_candidate** | candidate_id, outlier_handler, protected_siblings, missing_protections, score |
| **handler_protection** | handler_id, actor, guards, nonce_verdict, ownership_check, sanitizers |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Extract handlers and protection sets
2. Cluster by sink, resource, and AST similarity
3. Compute consensus protections within each cluster
4. Flag outliers missing consensus protection on a paid sink
5. Check whether outlier is intentionally public by actor and operation semantics
6. Emit candidate with protected sibling evidence

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `sibling_handler_asymmetry` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Handler clusterer, Protection comparator.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Outlier scorer, Evidence renderer.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Create and update check capability, delete does not
- AJAX handler checks ownership, REST twin trusts object ID
- Public search handler is not flagged merely because admin export is protected
- Same update function called from guarded admin and unguarded AJAX keeps unguarded path

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Precision on labelled asymmetries** | At least 85 percent |
| **Recall on sibling mutants** | At least 90 percent |
| **Triage time** | Side-by-side evidence reduces decision minutes |
| **False positive reasons** | Tracked by intentional-public category |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Intentionally public operations look asymmetric
- Similarity clustering may group unrelated handlers
- Protection may be in caller or framework layer outside handler
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Similarity** | Sink and resource first, AST second, name last |
| **Consensus threshold** | At least two protected siblings or one exact twin |
| **Intentional public** | Actor and operation allowlist with human label feedback |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `sibling_handler_asymmetry`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 17. Patch-Pair Variant Miner and Clone Amplification

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 3 |
| Effort | L, 2 weeks |
| Primary module | `wp_audit_harness/variant_miner/` |
| Dependencies | 02 AST cache, 03 freshness, 16 siblings |
| Feature flag | `patch_variant_clone_amplification` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Mine incomplete fixes and clone clusters so one validated pattern produces several distinct, correctly routed candidates.

## 2. Problem

A security patch often fixes one path while sibling callers, alternate entrypoints, or copied code in other plugins remain vulnerable.

**Current evidence:** Version history and corpus scale are already project priorities. One pattern insight should become a portfolio, not a single report.

## 3. Goals

- Diff vulnerable and patched versions at function level
- Find other callers and entrypoints reaching the same sink without the new guard
- Fingerprint normalized AST clones across the corpus
- Enumerate affected slugs with installs and routing eligibility

## 4. Non-goals

- No submitting duplicates of the same software issue
- No assuming vendored code is reachable in every host plugin
- No using patched code to claim the patched version is vulnerable
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit variants --slug plugin --from-version 1.0 --to-version 1.1
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Patch differ** | Added guard, sanitizer, capability, nonce, and validation changes |
| **Variant searcher** | Same sink, same pattern, alternate parameter, alternate entrypoint |
| **Clone fingerprinter** | Normalized AST MinHash and exact hash clusters |
| **Amplification queue** | Affected slugs ranked by installs, actor reachability, and duplicate risk |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Patch differ produces deterministic intermediate evidence.
3. Variant searcher applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `patch_variant_clone_amplification` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **patch_change** | slug, from_version, to_version, function, change_kind, evidence |
| **variant_candidate** | candidate_id, source_patch, slug, version, pattern, actor, sink, similarity |
| **clone_cluster** | cluster_id, fingerprint, occurrences, representative_function |
| **clone_occurrence** | cluster_id, slug, version, path, function, reachable_actor |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Diff versions and classify security-relevant changes
2. Extract the vulnerable pattern as AST and protection-set signature
3. Search same plugin for unpatched callers and entrypoints
4. Search corpus clone clusters for the same normalized function
5. Prove host-plugin reachability and actor for each occurrence
6. Rank occurrences by EV and duplicate risk, suppress same-software duplicates

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `patch_variant_clone_amplification` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Patch differ, Variant searcher.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Clone fingerprinter, Amplification queue.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Patch adds capability to AJAX handler but REST twin remains unguarded
- Vendored vulnerable function appears in five plugins with different installs
- Patched clone with guard present is excluded
- Copied but unreachable vendor function is parked, not submitted

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Variant precision** | Human-labelled share valid |
| **Amplification factor** | Distinct candidates per source pattern |
| **Clone cluster precision** | Sampled manual audit of clusters |
| **Time from patch to variant queue** | Median hours for watched slugs |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Program duplicate rules for vendored libraries must be checked per case
- Clone similarity does not prove reachability
- Patch may be a refactor, not a security fix
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Fingerprint** | Exact normalized hash plus MinHash near-clone search |
| **Reachability** | Required before candidate creation |
| **Duplicate handling** | Same slug suppressed, distinct software routed separately with disclosure note |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `patch_variant_clone_amplification`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 18. Duplicate Predictor and Exclusive-Program Router

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 week |
| Primary module | `cog6_export/router/` |
| Dependencies | 01 EV scheduler, 07 prerequisites, 21 portfolio |
| Feature flag | `duplicate_predictor_program_router` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Choose the exclusive destination with maximum expected value, or park the candidate, before spending a pending slot.

## 2. Problem

Candidates are routed by habit even though scope, payout, rejection cost, and duplicate probability differ sharply between Wordfence and Patchstack.

**Current evidence:** Wordfence standard scope is class and install dependent. Patchstack accepts a broader class set but pays from an XP pool and reduces bounty by rejection rate.

## 3. Goals

- Encode program scope and payout tables as versioned data
- Predict duplicate probability from popularity, age, class, and history
- Compare Wordfence and Patchstack EV including rejection and XP effects
- Record routing reason and policy version on every candidate

## 4. Non-goals

- No double submission of the same vulnerability
- No guessing unpublished program rules
- No routing contributor-or-higher bugs as low-privilege
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit route --candidate candidate.json --program auto
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Policy tables** | Class, actor, installs, tier, exclusions, closed software, premium limits |
| **Duplicate model** | Logistic model over installs, age, class grep-ability, prior CVEs, freshness |
| **EV comparator** | Payout, duplicate, rejection, pending-slot, and time costs by program |
| **Router receipt** | Destination, park reason, policy hash, and estimator inputs |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Policy tables produces deterministic intermediate evidence.
3. Duplicate model applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `duplicate_predictor_program_router` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **routing_decision** | candidate_id, destination, expected_payout, p_duplicate, p_rejection, ev, policy_version, reason |
| **policy_rule** | program, class, actor, min_installs, tier, payout_band, exclusions |
| **duplicate_features** | candidate_id, installs, plugin_age_days, class, prior_cve_count, days_since_update |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Classify candidate by program taxonomy, not internal CWE alone
2. Apply hard scope gates before payout estimation
3. Estimate duplicate and rejection probabilities
4. Compute EV for Wordfence, Patchstack, park, and discard
5. Apply holiday or program-focus windows as routing modifiers with expiry
6. Write receipt with policy version and all inputs

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `duplicate_predictor_program_router` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Policy tables, Duplicate model.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement EV comparator, Router receipt.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Stored XSS at 600 installs routes as common-and-dangerous, other class at 600 installs does not route to standard Wordfence
- CSRF with real impact routes to Patchstack review or park, not Wordfence
- High-threat at 30 installs routes to Wordfence if repository listed
- Closed plugin is parked regardless of technical severity

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Routing accuracy** | Against human program decisions on labelled candidates |
| **Duplicate rate** | Submitted duplicate share trending down |
| **Out-of-scope submission rate** | Near zero after router adoption |
| **EV calibration** | Predicted versus actual payout by program |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Program rules change and must be versioned with effective dates
- Patchstack XP pool value varies by month and competition
- Duplicate model may encode popularity bias against high-install finds
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Policy source** | Manual versioned tables from official program pages, reviewed monthly |
| **Parked candidates** | Re-evaluated on tier unlock, install crossing, or policy change |
| **Exclusivity** | Router chooses one destination and locks candidate state |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `duplicate_predictor_program_router`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 19. Lab Differential Confirmer with Delta Debugging

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 4 |
| Effort | L, 2 to 3 weeks |
| Primary module | `runtime_lab/differential/` |
| Dependencies | 04 actor, 06 nonce exposure, 20 triage slice |
| Feature flag | `lab_differential_confirmer` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Automatically confirm or refute the best candidates in a disposable local WordPress, then minimise the reproduction for the report.

## 2. Problem

Static survivors still require manual validation, and submitting unvalidated candidates burns false-positive budget.

**Current evidence:** Runtime lab and echo-token machinery exist as opt-in research, but they are not integrated as a confirmation gate for top-EV survivors.

## 3. Goals

- Run actor-matrix differential tests against snapshot-isolated local WordPress
- Use benign unique markers and state diffs, not destructive payloads
- Instrument sink and state observations through the mu-plugin agent
- Delta-debug request parameters while marker arrival persists

## 4. Non-goals

- No live site testing
- No automatic submission
- No destructive file, user, or option changes outside disposable snapshot
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit lab confirm --candidate candidate.json --actors anon,subscriber,admin --snapshot reset
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Snapshot runner** | Disposable WordPress with pinned images, no network, resource limits, reset per candidate |
| **Request builder** | Entrypoint, actor session, nonce acquisition path, parameter names and benign marker values |
| **Observer agent** | Dispatch, sink, storage, file, and option observations with echo token |
| **Delta debugger** | Removes parameters and simplifies values while confirmation predicate holds |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Snapshot runner produces deterministic intermediate evidence.
3. Request builder applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `lab_differential_confirmer` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **lab_run** | run_id, candidate_id, slug, version, snapshot_id, actor, verdict, started_at, duration |
| **lab_observation** | run_id, kind, sink, marker_seen, state_diff, evidence_path |
| **minimised_repro** | candidate_id, actor, entrypoint, required_params, optional_params_removed, prerequisites, steps |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Select only top-EV candidates above lab threshold
2. Build request skeleton from entrypoint, source parameters, and nonce mint path
3. Run anonymous, subscriber or customer, and administrator differentials on fresh snapshots
4. Confirm only if marker reaches sink or low-privilege state change occurs
5. Delta-debug parameters while predicate holds
6. Write minimised reproduction and evidence into packet draft, human still approves

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `lab_differential_confirmer` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Snapshot runner, Request builder.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Observer agent, Delta debugger.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Subscriber marker updates option, anonymous does not, verdict records exact actor
- Guarded handler returns error and no state diff, candidate refuted
- Removing optional parameters keeps confirmation, removing required parameter breaks it
- Lab refuses non-local or non-snapshot target

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Confirmation precision** | Lab-confirmed candidates validated by human or program |
| **Refutation value** | False survivors killed before submission |
| **Median lab time** | Under 5 minutes per candidate including reset |
| **Packet completeness** | Minimised repro present for every lab-confirmed candidate |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Plugin setup may require configuration that changes prerequisites
- Marker design must be benign and class-specific
- Lab flakiness can create false refutations, so infrastructure failure is unknown not negative
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Target safety** | Local Docker context and snapshot only, hard fail otherwise |
| **Marker values** | Unique benign tokens, no executable payloads |
| **Failure semantics** | Infrastructure error equals unknown, never refuted |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `lab_differential_confirmer`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 20. Active-Learning Triage Slice

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 1 |
| Effort | M, 1 to 2 weeks |
| Primary module | `wp_audit_harness/triage/` |
| Dependencies | 04 actor, 05 guard proof, 18 router |
| Feature flag | `active_learning_triage_slice` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** One screen per decision, correct lines, and labels that improve the queue instead of disappearing into notes.

## 2. Problem

Humans review survivors from scattered JSON, wrong line numbers, and missing actor or guard evidence, so decision time dominates the funnel.

**Current evidence:** CPG sink line attribution was wrong in 63 of 65 smoke survivors, with median delta plus 11 lines.

## 3. Goals

- Render a single triage slice with registration, actor, path, guard, sanitizer, sink, payout, and duplicate evidence
- Fix sink line attribution using AST node ranges
- Capture disposition and reason with one keystroke
- Select uncertain and cluster-representative candidates for labelling

## 4. Non-goals

- No web dashboard before CLI slice proves value
- No opaque confidence score without evidence
- No auto-labelling from model output
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit triage --queue queue.jsonl --mode active
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Slice builder** | Assembles candidate evidence into a bounded, ordered view |
| **Line attributor** | AST node range for sink, source, guard, and registration lines |
| **Label capture** | Disposition, reason taxonomy, human minutes, and evidence links |
| **Active selector** | Uncertainty plus cluster representativeness plus EV sampling |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Slice builder produces deterministic intermediate evidence.
3. Line attributor applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `active_learning_triage_slice` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **triage_slice** | candidate_id, actor, entrypoint_evidence, path_hops, guard_verdict, sanitizer_verdict, sink_evidence, payout_estimate, duplicate_evidence, closure |
| **human_label** | candidate_id, disposition, reason, human_minutes, labeller, labelled_at |
| **label_reason** | reason_code, description, applies_to_class |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Build slice from receipts, not raw scanner output
2. Order evidence by decision relevance: actor, guard, source, path, sink, impact, routing
3. Show unknowns explicitly with the cheapest next check
4. Capture label and time, propagate cautiously to clones and siblings
5. Select next candidate by EV, uncertainty, and cluster coverage
6. Export labels to scheduler, router, and calibration factory

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `active_learning_triage_slice` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Slice builder, Line attributor.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Label capture, Active selector.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Sink line in slice matches AST node line deep inside a function
- Guarded candidate shows dominating guard and can be killed in one decision
- Nonce-exposed candidate shows mint and verify evidence together
- Label reason propagates as suggestion, not verdict, to clone cluster

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Median decision minutes** | Under 3 minutes per survivor |
| **Top-10 precision** | Measured on labelled queue |
| **Line attribution accuracy** | 100 percent on fixture set |
| **Labels per validated find** | Trending down as active selection improves |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Slice may hide context needed for logic bugs, so full file view remains one command away
- Label taxonomy drift makes training data noisy
- Active selection may over-sample weird candidates and starve EV queue
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Interface** | CLI first, dashboard only after slice schema stabilises |
| **Reason taxonomy** | Fixed codes plus free-text note |
| **Propagation** | Suggestions only, human confirms each submission candidate |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `active_learning_triage_slice`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 21. Portfolio Optimizer for Slots, Rejection Budget, and Tier Unlock

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 week |
| Primary module | `cog6_export/portfolio/` |
| Dependencies | 01 EV scheduler, 18 router, 19 lab confirmation |
| Feature flag | `portfolio_optimizer` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Schedule submissions as a portfolio under slot, time, rejection, and tier-unlock constraints.

## 2. Problem

Good candidates submitted in the wrong order can exhaust pending slots, trigger false-positive throttling, or delay tier unlock that expands future scope.

**Current evidence:** Standard researchers have 10 pending in-scope reports. Repeated false positives trigger throttling. Patchstack reduces bounty by rejection rate.

## 3. Goals

- Model pending slots, expected triage time, and monthly bonus timing
- Track false-positive and rejection budget as scarce capital
- Value tier-unlock progress in candidate EV
- Gate submission on packet completeness

## 4. Non-goals

- No automatic submission
- No gaming program rules or duplicate submission
- No submitting marginal candidates to fill slots
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit portfolio plan --candidates routed.jsonl --pending 3 --month 2026-12
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **State tracker** | Pending reports, outcomes, false positives, rejections, tier progress, monthly counts |
| **Scheduler** | Knapsack and sequencing optimisation under slot and risk constraints |
| **Packet gate** | Completeness checklist for version, installs, actor, prerequisites, evidence, dedupe |
| **Outcome recorder** | Program decision, payout, duplicate, rejection reason, triage duration |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. State tracker produces deterministic intermediate evidence.
3. Scheduler applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `portfolio_optimizer` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **portfolio_state** | program, tier, pending_count, false_positives_window, rejections, validated_count, tier_progress |
| **submission_plan** | candidate_id, program, submit_order, submit_after, ev, risk_cost, packet_complete |
| **program_outcome** | candidate_id, program, decision, payout, duplicate, rejection_reason, submitted_at, decided_at |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Import routed candidates with EV and uncertainty
2. Apply packet completeness gate before scheduling
3. Compute risk cost from false-positive probability and remaining budget
4. Add tier-unlock value to qualifying critical and high candidates
5. Optimise order under pending-slot and expected triage-time constraints
6. Hold marginal candidates until lab confirmation, tier change, or policy window changes

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `portfolio_optimizer` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement State tracker, Scheduler.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Packet gate, Outcome recorder.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Marginal candidate is held when false-positive budget is nearly exhausted
- Tier-qualifying high candidate outranks slightly higher immediate EV candidate
- Incomplete packet cannot enter submission plan
- Patchstack candidate timing considers month boundary and rejection rate

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Pending slot utilisation** | High without marginal submissions |
| **False-positive rate** | Below program throttle thresholds with margin |
| **Time to tier unlock** | Tracked from first validated report |
| **Realised EV per slot** | Actual payout and outcome versus prediction |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Program triage times vary and are partly unobservable
- Tier rules change, requiring versioned policy tables
- Optimiser may delay a candidate until duplicate risk rises, so age decay is included
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Submission** | Human approves every report, optimiser only plans |
| **Risk budget** | Conservative default, operator configurable |
| **Packet gate** | Hard gate, override requires written reason |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `portfolio_optimizer`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence


---

# 22. Synthetic Mutant and Patch-Pair Calibration Factory

| Field | Value |
| --- | --- |
| Status | Proposed, not implemented |
| Build wave | Wave 2 |
| Effort | M, 1 to 2 weeks |
| Primary module | `wp_audit_harness/evaluation/mutants.py and tests/mutants/` |
| Dependencies | 02 AST cache, 20 labels |
| Feature flag | `mutant_calibration_factory` |
| North-star metric | Validated finds per human hour and expected dollars per pending slot |

## 1. Purpose

This is a standalone development plan for EchoGraph / wp-audit-harness. The project exists to find WordPress plugin vulnerabilities that can be submitted to Wordfence or Patchstack for money. This plan is justified only if it increases validated finds per human hour, increases expected payout per pending-report slot, reduces duplicate or false-positive risk, or reduces time from plugin release to valid report.

**Money mechanism:** Generate labelled vulnerable and patched pairs at scale so every gate change proves it finds bugs without killing patched code.

## 2. Problem

Analyzer changes are judged by survivor counts and anecdotes because labelled true positives and patched twins are scarce.

**Current evidence:** Seed20 labels are reason categories, not binary truth, and the 100-plugin evaluation set must not be tuned against.

## 3. Goals

- Mutate real plugins into vulnerable variants with known ground truth
- Generate inverse patched twins for false-kill measurement
- Use public vulnerable and patched version pairs with time split
- Calibrate true-positive probability by class and evidence pattern

## 4. Non-goals

- No tuning against the held-out 100-plugin evaluation set
- No mutants that do not compile or register
- No synthetic data presented as real-world precision
- No automatic report submission. A human approves every submission.
- No probing of live sites. Dynamic work, where relevant, is local-lab only.
- No opaque score without evidence receipts that a human can inspect.

## 5. Operator workflow

Primary command shape:

```bash
wp-audit mutants build --corpus plugins --operators guard-removal,nopriv,nonce-ignore --out mutants/
```

The operator should be able to run this offline by default, inspect the evidence for every kill, park, promotion, or routing decision, and override a decision with a recorded reason. Online inputs, where this plan needs them, enter only through the existing opt-in fetcher with provenance and cache timestamps.

## 6. Architecture

| Component | Responsibility |
| --- | --- |
| **Mutation operators** | Guard removal, nopriv conversion, permission callback weakening, sanitizer removal, loose comparison, nonce exposure, key-control introduction |
| **Twin builder** | Patched counterpart for every vulnerable mutant |
| **Evaluation runner** | Runs pipeline on mutant and twin, records flip behaviour by gate |
| **Calibration store** | Outcome by class, operator, evidence pattern, and analyzer version |

Data flow:

1. Inputs arrive from the previous cog or queue with slug, version, artifact hash, and policy version.
2. Mutation operators produces deterministic intermediate evidence.
3. Twin builder applies the core computation for this plan.
4. Remaining components validate, rank, or package the result.
5. Outputs are written as JSONL or SQLite records with receipt hashes, analyzer version, and unknown reasons where evidence is incomplete.
6. Cog 5 triage and Cog 6 export consume the output without re-deriving the same facts.

Integration rules:

- Preserve existing receipt-chain and run-manifest provenance.
- Unknown is a first-class result. Unknown never means clean, safe, anonymous, or in scope.
- Every kill, park, promotion, and routing decision carries file, line, rule, and evidence where applicable.
- The feature starts behind the `mutant_calibration_factory` flag and can be disabled without changing artifact schemas for older runs.

## 7. Schemas and data contracts

| Record | Fields |
| --- | --- |
| **mutant_case** | case_id, base_slug, base_version, operator, target_file, target_line, expected_class, expected_actor |
| **mutant_result** | case_id, analyzer_version, vulnerable_detected, patched_killed, candidate_id, kill_gate |
| **calibration_bucket** | class, evidence_pattern, predicted_p, observed_p, sample_count |

Schema requirements:

- Add a schema version field to every persisted record.
- Use stable candidate, entrypoint, and artifact identifiers already present in the pipeline.
- Store policy, parser, stub, and analyzer versions wherever they can change the verdict.
- Write JSONL for reviewable outputs and SQLite or DuckDB only where query volume requires it.
- Reject malformed records at load time with a named error, never silently coerce them.

## 8. Core computation

1. Select base plugins with parseable code and known entrypoints
2. Apply one semantic mutation at a time and verify syntax and registration
3. Build patched twin by inverse mutation or original code
4. Run sieve and deep pipeline on both
5. Score detection on vulnerable and kill on patched separately
6. Feed calibration buckets to EV scheduler with synthetic-data flag

Determinism requirement: two runs on the same artifact, policy, parser, and stub versions must produce byte-identical decision records apart from timestamps and run identifiers. Any sampling must use a recorded seed.

## 9. Phased implementation

### Phase 0. Contract and fixtures

Tasks:

- Freeze the schemas in section 7 and add JSON schema or dataclass validation.
- Capture the current baseline metric before changing behaviour.
- Add the fixture cases in section 10 as failing tests.
- Add the `mutant_calibration_factory` flag, default off, with run-manifest recording.

Acceptance criteria:

- Fixtures exist in the repository and fail for the expected reason.
- Baseline numbers are recorded in the plan implementation notes.
- Schema validation rejects malformed records in tests.

### Phase 1. Minimum viable computation

Tasks:

- Implement Mutation operators, Twin builder.
- Wire the CLI command in section 5.
- Emit receipts and unknown reasons for every decision.
- Keep deep-pipeline integration read-only in this phase.

Acceptance criteria:

- All Phase 0 fixtures pass.
- Output records validate against the frozen schema.
- Two-run determinism test passes.

### Phase 2. Pipeline integration

Tasks:

- Implement Evaluation runner, Calibration store.
- Integrate with the relevant cog boundary and Cog 5 triage evidence.
- Add corpus-scale batch execution with resume and checkpoint behaviour.
- Add kill, park, promotion, and unknown counts to pipeline summary.

Acceptance criteria:

- Seed controls show no false kills.
- Phase 1 ten-plugin smoke run completes with explainable count changes.
- Feature flag off reproduces prior behaviour.

### Phase 3. Calibration and rollout

Tasks:

- Run on the 50-plugin development set, label outcomes, and tune thresholds there only.
- Do not tune against the held-out 100-plugin evaluation set.
- Compare predicted and observed outcomes by class and install band.
- Document operator workflow, failure modes, and rollback.

Acceptance criteria:

- Metrics in section 11 meet target or the plan is explicitly parked with reasons.
- Human review confirms evidence slices are decision-ready.
- Rollout decision is recorded: enable by default, keep flagged, or kill.

## 10. Testing

Required fixtures:

- Removing capability check flips candidate from killed to survivor
- Changing ajax to nopriv changes actor to anonymous
- Ignoring wp_verify_nonce return creates candidate, terminating check kills twin
- Loose in_array mutant is detected, strict twin is killed

Additional test layers:

- Unit tests for each component in section 6.
- Property tests for determinism, schema validation, and unknown handling.
- Regression tests on seed20 controls and mutant vulnerable and patched twins where applicable.
- Corpus smoke test on the Phase 1 ten-plugin set with runtime and memory recorded.
- Held-out evaluation only after thresholds are frozen.

## 11. Metrics, success, and kill criteria

| Metric | Target |
| --- | --- |
| **Mutant detection rate** | By operator and class, target at least 90 percent for supported operators |
| **Patched twin kill rate** | At least 95 percent |
| **Regression gate** | No operator drops more than 2 points without explicit waiver |
| **Calibration sample size** | Reported separately for synthetic and real labels |

Kill or park this plan if, after Phase 3, it does not improve validated finds per human hour, expected dollars per pending slot, duplicate rate, false-positive rate, or decision time on labelled data. Survivor count alone is not success.

## 12. Risks and mitigations

- Mutants may be easier than real bugs and inflate confidence
- Mutation may break plugin behaviour beyond the target handler
- Overfitting to operators instead of real patterns
- Account risk: any feature that increases submissions must also measure false-positive and rejection risk before rollout.
- Precision risk: unknown evidence must penalise EV rather than silently promote a candidate.
- Maintenance risk: WordPress, framework, and program-policy semantics are versioned inputs, not constants buried in code.

## 13. Open decisions

| Decision | Default recommendation |
| --- | --- |
| **Operator order** | Guard, actor, nonce, sanitizer, key-control first |
| **Data flag** | Synthetic outcomes never mixed silently with real outcomes |
| **Held-out set** | 100-plugin evaluation remains untouched by mutant tuning |

Revisit a default only with labelled evidence, a program-policy change, or a measured runtime problem. Record the decision and date in this file when it changes.

## 14. Rollout and rollback

- Ship behind `mutant_calibration_factory`, default off.
- Enable for the ten-plugin smoke set, then the 50-plugin development set.
- Compare counts, runtime, labels, and human decision time against baseline.
- Roll back by disabling the flag. Persisted records remain readable because schema version is stored.
- Do not delete receipts or labels during rollback; they are calibration data.

## 15. Definition of done

- [ ] Schemas frozen, versioned, and validated
- [ ] Fixtures in section 10 pass
- [ ] Seed controls show no false kills
- [ ] Determinism test passes
- [ ] Pipeline summary exposes counts and unknown reasons
- [ ] Triage slice shows the new evidence where relevant
- [ ] Metrics in section 11 measured on labelled data
- [ ] Operator documentation updated
- [ ] Rollout or kill decision recorded with evidence
