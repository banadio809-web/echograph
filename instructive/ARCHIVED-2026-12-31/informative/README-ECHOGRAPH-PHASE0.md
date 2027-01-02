# EchoGraph Phase 0 starter pack v2 (reconciled)

Drop-in scaffold for wp-audit-harness. Merges into existing folders.
Overwrites nothing except files with identical EchoGraph paths.

## Install

1. Unzip this pack.
2. Copy its folders into the wp-audit-harness repo root, merging:
   wp_audit_harness/, schema/, policies/, runtime_lab/, tests/, docs/
3. From the repo root, run the Phase 0 tests:

   py -m unittest discover -s tests -p "test_echograph_phase0.py" -v

   On Linux/macOS use python3 instead of py.

Expected: Ran 10 tests ... OK

## What you got

- wp_audit_harness/echograph/ models, receipts, safety, store
- schema/echograph/ 7 JSON Schemas
- policies/echograph/ sinks, sanitizers, sources, payload
  families, guard models (starter policies, version 0.1.0)
- tests/test_echograph_phase0.py
- docs/echograph/phase0-checklist.md

Next ticket after tests pass: EG-003, synthetic fixture plugins.

Read docs/echograph/reconciliation.md first. It maps EchoGraph
onto the existing cog1 to cog6 layout and flags which parts of
this pack are provisional pending the storage ADR and the
existing receipt schemas.
