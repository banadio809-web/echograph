# 07 — Data & Workflow Substrate (DuckDB/Parquet, Temporal, Observability, Parsing)
**Priority:** P2, streaming P3 · **Effort:** 2–4 weeks phased · **Depends on:** 01 event schemas

## Problem
Candidates, findings, labels, and corpus facts need cheap analytical queries; long audits need durable workflow state; the pipeline needs correlated observability. Streaming (Confluent/Kafka) is premature until event schemas, idempotency, and worker boundaries are stable.

## Goals
- **DuckDB + Parquet:** local SQL over candidates/findings/labels/corpus facts; query Parquet directly, stream larger-than-memory files. No warehouse.
- **Temporal:** durable workflows for long audits, human triage waits, disclosure timelines, retries/timers/signals; resumes after worker failure.
- **OpenTelemetry:** traces/metrics/logs correlated across intake, graph build, gates, external tools, agent review.
- **tree-sitter:** fast incremental parsing with error recovery for malformed/partial files (complement, not replacement, for CPG parser).
- **ast-grep:** structural pattern search/rewrite for corpus triage and rule prototyping.
- **Streaming decision gate:** Kafka/Confluent only when many workers/consumers need the same live event stream.

## Phases
### Phase 1 — Analytical store (1 week, do early)
- [ ] Export candidates, decisions, labels, coverage, corpus facts to partitioned Parquet (`date/slug/sink_class` or similar); schema versioned.
- [ ] DuckDB query pack: rule precision joins (Plan 06), survivor funnels, corpus exposure (Plan 04), author patterns.
- [ ] Export is derived data: rebuildable from ledger + CAS (Plan 01) at any time.
- **Accept:** analyst questions answered in SQL locally in seconds; rebuild-from-source test passes.

### Phase 2 — Observability (1 week)
- [ ] OTel instrumentation: trace per artifact through intake→parse→graph→gates→(sandbox)→verdict; span attributes = artifact hash, rule ids, tool versions.
- [ ] Metrics: stage latency, parse coverage, survivor rate, cache hits, sandbox boot time.
- [ ] Structured logs with trace/artifact correlation; no secrets/sentinel leakage in logs.
- **Accept:** one trace id reconstructs a finding's full pipeline journey.

### Phase 3 — Parsing/triage tools (1 week, parallelizable)
- [ ] tree-sitter PHP for incremental re-parse on diff (Plan 01 changed files) and malformed-file triage; measure vs current parser.
- [ ] ast-grep rule prototyping workflow: pattern → corpus hit count (Plan 04) → promote to Datalog rule (Plan 02) or discard.
- **Accept:** prototype-to-measured-rule loop documented and used for ≥3 patterns.

### Phase 4 — Durable workflows with Temporal (1–2 weeks, after schemas freeze)
- [ ] Workflows: audit run (fan-out per artifact, retries with backoff), human triage (signal-based wait, SLA timers), disclosure timeline (timers, reminders, state machine).
- [ ] Idempotent activities keyed by artifact hash + stage + tool version; safe replay.
- [ ] Migration path: current runner → Temporal activities without changing stage logic.
- **Accept:** kill worker mid-audit; workflow resumes, no duplicate verdicts, no lost triage state.

### Phase 5 — Streaming decision gate (P3, evaluate only)
Adopt Confluent/Kafka **only if** all true:
- [ ] ≥3 independent consumers need same live events (not just pipeline stages).
- [ ] Event schemas versioned + idempotent consumers proven under Temporal/ledger model.
- [ ] Throughput/latency requirements exceed ledger+polling measurably.
Otherwise: append-only ledger (Plan 01) + Temporal remains the substrate. Document decision with measurements either way.

## Event schema (shared contract)
```json
{"event_id": "uuid", "ts": "...", "type": "artifact.ingested|candidate.created|verdict.changed|label.added|...",
 "slug": "...", "artifact_hash": "sha256:...", "schema_version": 1, "producer": "intake|graph|gates|sandbox",
 "payload": {}}
```
Consumers must be idempotent on `event_id`; ordering guaranteed per slug only, never globally assumed.

## Testing
Parquet schema evolution test; Temporal replay/kill tests; OTel trace completeness check in CI; ast-grep/tree-sitter benchmark fixtures.

## Metrics
Query latency, pipeline stage latency, workflow recovery time, duplicate-verdict rate (target 0), trace coverage %.

## Risks
- **Premature platform:** Temporal/Kafka before schemas freeze = expensive rework; phase gates prevent.
- **Parquet staleness:** exports timestamped + rebuildable; never source of truth.
- **Observability cost:** sampling for high-volume spans; artifact hash as attribute, not metric label (cardinality).

## Open decisions
Temporal self-host vs cloud; Parquet partition scheme; OTel backend; streaming gate review date.
