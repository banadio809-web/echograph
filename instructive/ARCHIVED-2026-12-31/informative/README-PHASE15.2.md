# Phase 15.2: frontier computes verdict from adapter schema

candidates.jsonl has no verdict or score field. Frontier now normalizes
the nested adapter schema (entrypoint/sink/literals/guards_observed)
and computes verdict: high actor is out, sink arg 0 or superglobal
name expression is strong in_scope, low actor value control is weak.
Base score derives from actor, installs tier, and static_confidence.

Run:
```
py -m unittest tests.test_echograph_phase152 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 30 --out frontier.jsonl
```
