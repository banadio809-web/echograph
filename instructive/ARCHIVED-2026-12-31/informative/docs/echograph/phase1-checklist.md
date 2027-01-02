# EchoGraph Phase 1 checklist

Objective: hypothesis compiler for SQLi, XSS, unauthorized state
write. Static analysis proposes, the compiler formalizes, dynamic
work later proves or refutes.

- [x] EG-101 Entrypoint inventory adapter shape: normalized
      candidate record, schema/echograph/candidate.schema.json.
      Cog3 and cog4 mapping adapters still to write against their
      real schemas.
- [x] EG-102 Sink and context classification from
      policies/echograph/sinks.json, unknown sinks degrade the
      receipt instead of failing or silently passing.
- [x] EG-103 Guard expectation: capability, nonce, both,
      permission callback, none observed, and non-dominating
      guards distinguished.
- [x] EG-104 Storage join: write candidate plus stored read
      candidate on the same container compile to one stored
      hypothesis, writer entrypoint and actor, reader sink.
- [x] EG-105 Genome constraints: parameters, nonce action,
      payload family with minimum variants, differentials.
- [x] EG-106 Instrumentation manifest: only the relevant sink
      hook, storage containers, and dispatch hook.
- [x] EG-107 Prior scoring risk x uncertainty x novelty, and
      canonical deduplication merging origins and evidence.
- [x] EG-108 Compiler CLI with deterministic output hash and
      receipt: python -m wp_audit_harness.echograph.compiler

Phase gate status: recall on synthetic fixtures is 6 of 6 against
tests/fixtures/echograph/index.json, from 9 candidate records
with 2 storage joins and 1 merged duplicate. Labeled pair recall
waits on real cog3 and cog4 candidate mapping.

Safe variants compile as proposed hypotheses with lower log odds.
The compiler never refutes. Refutation is dynamic.
