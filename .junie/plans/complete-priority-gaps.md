---
sessionId: session-261228-023105-4dnk
---

# Requirements

### Overview & Goals
Turn the documented P0–P2 backlog into a durable, measurable path from plugin discovery through prioritization, safe evidence, human review, and outcome learning. Deliver all three priority tiers in dependency order, using a canonical lifecycle store behind adapters rather than replacing every existing subsystem at once.

### Scope
- **P0:** expected-value queue; root-cause and known/previously handled duplicate controls; authoritative program routing; a bounded prover for access-control and state-change findings.
- **P1:** content-aware corpus lifecycle; expanded local-lab roles, state, baseline, frontier, and isolation; improved WordPress static semantics; wired patch/clone variant mining; labeled outcome evaluation.
- **P2:** operator queue actions, complete human-reviewed report packets, and pending/embargo/patch/retest tracking.
- Preserve the existing separation between Cog 2 eligibility, EchoGraph research scope/ranking, static candidates, EchoSpider exposure, lab evidence, verified violations, and report readiness.

### Acceptance Criteria
- Re-running a scan is idempotent for unchanged source; changed plugin versions/source hashes invalidate stale candidates and enqueue affected work with lineage intact.
- Queue ranking explains its scope, value, duplicate/rejection risk, proof effort, and capacity inputs; it never overrides Cog 2 policy decisions.
- Static findings and exposure/joiner labels remain non-proof. Only properly bound, reproducible local-lab evidence can support verification, and human review remains required for packet readiness.
- Evidence collection is confined to allowlisted local sandboxes, uses bounded resources and safe canary state, and denies external egress.
- Review and report outcomes feed leakage-aware evaluation and confidence/ranking calibration; no automatic report submission is introduced.

# Technical Design

### Current Implementation
- `wp_audit_harness/echograph/models.py` derives `Hypothesis.canonical_key` from plugin and source/entry/sink context; `compiler.py` merges within a compile invocation, not across plugins or lifecycle events. `store.py` and `migrations/001_eg_tables.sql` provide an initial SQLite migration seam, while receipts and JSONL/NDJSON are distributed across modules.
- `corpus.py` selects by install floor and known slug, downloads plugin archives, and records SHA-256; it does not yet use source/version changes for requeue and stale-candidate invalidation.
- `cog2_eligibility/decision.py` defines a strict immutable versioned routing decision, distinct from `wp_audit_harness/echograph/scope.py` and `priors.py`. Cog 2 policy remains authoritative for program routing.
- `triage.py`, `oracles.py`, `runner.py`, `state_replay.py`, `stored.py`, `replay.py`, `sandbox.py`, and `safety.py` provide bounded local evidence and replay foundations. `cog7_seven/closure.py` binds separately supplied confirmed lab results; it is not itself a prover.
- `sandbox.py` has five standard roles and limited seed state. `frontier.py` ranks/collapses candidate frontiers. `variant_miner.py` and `evidence_merge.py` exist but are not an end-to-end patch/clone-to-queue pipeline.
- `wp_audit_harness/evaluation.py` already audits labeled records and computes grouped metrics; it is not connected to submission/report outcomes or ranking calibration. Cog 6 produces human-reviewed packet drafts.

### Key Decisions
- Create a canonical, versioned lifecycle store and migrate incrementally through adapters. Preserve subsystem ownership and existing receipt/artifact formats during transition; store stable identities, links, status history, source lineage, and outcomes centrally.
- Keep distinct identifiers for plugin/source versions, candidate occurrences, root causes, evidence, obligations, and reports. Similarity or clone correlation creates reviewable links, not silent merges.
- Start ranking with an auditable expected-value model and explicit unknowns. Calibrate only against held-out labeled outcomes; never treat an uncalibrated score as eligibility or proof.
- Extend the existing Python/CLI-oriented workflows for the operator queue. Keep Cog 2 policies/versioned decisions authoritative and revalidate them at report time.

### Proposed Changes
Build the work in dependency order: establish durable identity and corpus invalidation; add routing, known-issue/root-cause dedupe, ranking, and review operations; provide reproducible class-scoped local proof; improve dynamic and static coverage and connect variant mining; then close the loop with outcome labels, evaluation, and report lifecycle tracking. Existing components remain the integration points rather than creating a parallel scanner or proof service.

### Architecture Diagram
```mermaid
graph LR
Corpus-->Adapters
Scanner-->Adapters
EchoSpider-->Adapters
LocalLab-->Adapters
Adapters-->LifecycleStore
Cog2Policy-->Routing
LifecycleStore-->Routing
ScopePriors-->Ranking
Routing-->ReviewQueue
Ranking-->ReviewQueue
ReviewQueue-->Reports
Reports-->OutcomeLabels
OutcomeLabels-->Evaluation
Evaluation-->ScopePriors
```

The lifecycle store unifies identity and history, not verdict semantics: Cog 2 routing, research ranking, EchoSpider exposure, lab verification, human review, and packet readiness remain separate gates.

### Risks
- Over-aggressive root-cause or clone matching can hide distinct issues; retain source/version-specific occurrences, explainable match evidence, and human merge decisions.
- Expected-value rankings can appear precise before outcome data exists; expose inputs/uncertainty and delay calibration claims until the benchmark has sufficient held-out labels.
- Plugin updates or policy changes can stale queued reports; retain version lineage and require current-source and current-policy revalidation before packet readiness.
- Dynamic testing can produce misleading state if the lab is contaminated; require baseline attribution, per-plugin reset/rollback, bounded canaries, and receipt-backed controls.

# Testing

### Validation Approach
Add focused regression tests alongside each implementation stage, then run the relevant module suites and the full project suite. Keep positive and negative controls and validate both data contracts and end-to-end state transitions.

### Key Scenarios
- Unchanged corpus input is idempotent; changed version/hash creates new lineage, expires stale occurrences, and requeues only affected work.
- Same-root-cause findings across handlers/plugins are grouped with traceable members; unrelated issues remain independently reportable; known, patched, submitted, rejected, and duplicate cases produce explicit reasons.
- Program routing respects versioned Cog 2 policies, while research scope and ranking remain independent.
- A candidate can move through candidate, corroborated, lab-supported/refuted, human-reviewed, and packet-ready states only with the required evidence and bindings.
- Baseline, role, seeded-state, configuration, and reset cases are reproducible; sandbox target/egress/resource-limit failures fail closed.
- Patch/clone variants re-enter the queue with lineage and do not become confirmed solely from similarity or a patch pattern.
- Outcome labels produce leakage-aware evaluation by relevant detector/class/guard/entry/actor dimensions and do not leak clone groups across train/test splits.

### Edge Cases
- Missing or stale advisory, scope, install, policy, source-hash, and outcome data remain explicit unknowns rather than implicit passes.
- Plugin slug/version normalization, shared vendor code, forks, changed rules, partial receipts, failed activation/setup, and contradictory human labels preserve auditability and do not silently discard work.
- Report revalidation catches source updates or policy changes while a report is pending.

# Delivery Steps

### ✓ Step 1: Establish lifecycle identity, migrations, and corpus invalidation
Corpus and finding records have durable versioned identities and changed source is requeued without duplicating unchanged work.

- Extend `wp_audit_harness/echograph/models.py` and the candidate contract to distinguish plugin/source version, occurrence, root-cause, obligation, evidence, and report identities.
- Evolve `store.py` and `migrations/001_eg_tables.sql` into the versioned lifecycle store; add adapters for current SQLite, JSONL/NDJSON, and receipt producers rather than replacing them in one cutover.
- Update `corpus.py` to persist normalized plugin identity, version, metadata, archive/source hash, fetch status, and change history; detect changed inputs and expire/requeue affected candidates.
- Add source/version lineage and idempotency checks, including slug/version edge cases and migration tests.

### ✓ Step 2: Implement policy-aware expected-value ranking and root-cause review queue
Operators can route and prioritize explainable candidate groups while known duplicates and scope failures are held with reasons.

- Extend `cog2_eligibility/policy_loader.py` and `decision.py` to expose/test the program routing matrix and report-time revalidation; keep program scope authoritative and separate from `echograph/scope.py`.
- Connect `priors.py`, `scope.py`, and `compiler.py` to a transparent queue score that records class/privilege payout band, eligible install/scope bands, detector reliability, duplicate risk, proof/package effort, capacity cost, and unknown inputs.
- Add corpus-level root-cause grouping and advisory/patched-changelog/submitted/rejected duplicate checks using source, handler, shared-component, and clone evidence; retain explainable links and per-plugin report-selection decisions.
- Add CLI/query-oriented queue actions for group, assign, snooze, reject, and promote, with reason codes and regression tests for routing, ranking, duplicate handling, and unknowns.

### ✓ Step 3: Build reproducible local proof recipes and class-scoped oracles
Access-control and state-change hypotheses can be safely supported or refuted with bound, replayable evidence in an isolated lab.

- Extend `schema/echograph/candidate.schema.json`, scanner bridge/compiler paths, and triage output with typed request recipe, relevant parameter/authentication context, seed requirements, expected effect, cleanup, and control metadata where extractable.
- Extend `oracles.py`, `runner.py`, `state_replay.py`, `stored.py`, and `replay.py` with deterministic evidence contracts, beginning with authorization and state-change; add supported class-specific oracles incrementally with positive/negative controls and explicit inconclusive outcomes.
- Use `sandbox.py` seeded canary state and `safety.py` allowlists/resource caps; deny external egress, avoid destructive actions, and retain reproducible receipts and minimized replay artifacts.
- Preserve the `cog7_seven/closure.py` explicit binding boundary so only separately produced, matching confirmed lab results can advance obligations; test refutation, mismatch, missing controls, and partial evidence.

### ✓ Step 4: Expand EchoSpider coverage and per-plugin lab isolation
Dynamic observations cover a reproducible baseline and broader plugin-driven roles, state, and application surfaces without cross-plugin contamination.

- Extend the `tools/echospider/` exploration flow and local `frontier.py` integration to derive pages/actions from introspection and include JavaScript-provided request context and enabled configuration states.
- Expand `sandbox.py` role and `SeedSpec` coverage for relevant standard/custom roles and private canary objects; add baseline WordPress/WooCommerce event attribution before assigning observations to a target plugin.
- Add per-plugin snapshot/reset/rollback, cleanup of generated state, outbound-network sinkhole, and failure taxonomy for dependencies, license/setup gates, activation failures, and quarantine.
- Validate role/baseline/frontier behavior and isolation with deterministic fixtures; keep exposure labels as corroboration, not proof.

### * Step 5: Complete static semantics and connect patch/clone variant mining
Static analysis models more WordPress authorization/dataflow semantics and verified patch/clone leads feed the same review queue with lineage.

- Extend the PHP AST engine under `tools/wp-audit-utility/` for the prioritized WordPress entry points, conditional registration, permission/capability semantics, nonce-as-CSRF distinction, context-sensitive sanitization/escaping, prepared-query misuse, and second-order/cross-request flows.
- Connect the 35-component source-evidence vocabulary to scanner rules, candidate contracts, obligations, and evidence merge; retain unknown/heuristic evidence as such.
- Expand `wp_audit_harness/variant_miner.py` and `evidence_merge.py` with patch-diff extraction, shared-component/clone fingerprints, explainable similarity thresholds, and a queue ingestion loop.
- Add fixture-backed positive/patched-negative regression cases and verify that variant similarity never promotes a finding to proof.

###   Step 6: Close the outcome, evaluation, and report lifecycle loop
Human review and report outcomes are queryable, evaluated, and used to improve ranking while report readiness remains gated.

- Add versioned label and outcome records for confirmed/refuted, duplicate, rejected, accepted, payout band, triage time, and revalidation, linked to candidate/root cause/report identities in the lifecycle store.
- Extend `wp_audit_harness/evaluation.py` with outcome joins, metrics/calibration by detector, class, guard, entry, and actor, and leakage-aware regression corpora for confirmed, refuted, and patched cases.
- Extend Cog 6 packet drafts with root-cause/component, affected version range, preconditions/privilege, reproducibility steps, impact, CVSS rationale, evidence references, remediation, and human-required fields.
- Track pending, embargo, patch, retest, and source/policy revalidation states; test that no packet is ready or submitted automatically without the required human and evidence gates.