# EchoGraph Phase 0 checklist

Objective: freeze contracts and prove the evaluation harness before
building engines.

- [x] EG-001 Schemas: hypothesis, genome, manifest, sink event,
      witness, receipt, benchmark pair (schema/echograph/)
- [~] EG-002 SQLite migrations for eg_ tables with indexes.
      Provisional pending ADR-0001 storage architecture.
- [x] EG-003 Synthetic fixture plugins: safe/vulnerable pairs for
      SQLi, XSS, unauthorized state write. Code and tests done,
      17 tests green in repo. Manual sandbox verification in
      runtime_lab still outstanding.
- [x] EG-004 Benchmark pair format plus synthetic example
- [~] EG-005 Receipt builder and adapter contract tests.
      Provisional pending existing cog3 and cog4 receipt schemas.
- [x] EG-006 Safety governor core: sandbox-only targets, egress
      deny, resource caps

Phase gate: schemas, fixtures, and benchmark format reviewed.
