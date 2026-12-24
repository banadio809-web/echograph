# EchoGraph Phase 0 checklist

Objective: freeze contracts and prove the evaluation harness before
building engines.

- [x] EG-001 Schemas: hypothesis, genome, manifest, sink event,
      witness, receipt, benchmark pair (schema/echograph/)
- [x] EG-002 SQLite migrations for eg_ tables with indexes
- [ ] EG-003 Synthetic fixture plugins: safe/vulnerable pairs for
      SQLi, XSS, unauthorized state write
- [x] EG-004 Benchmark pair format plus synthetic example
- [x] EG-005 Receipt builder and adapter contract tests
- [x] EG-006 Safety governor core: sandbox-only targets, egress
      deny, resource caps

Phase gate: schemas, fixtures, and benchmark format reviewed.
Next ticket: EG-003, fixture plugins.
