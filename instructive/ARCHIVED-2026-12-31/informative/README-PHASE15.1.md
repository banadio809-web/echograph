# Phase 15.1: frontier schema tolerance

Fixes frontier returning zero weak candidates when candidates.jsonl uses
scope/classification instead of verdict, or field aliases. Summary now
reports total_records and verdict_counts, plus a sample record when
nothing matches. Also fixes the zipshow docstring SyntaxWarning.

Run:
```
py -m unittest tests.test_echograph_phase151 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 30 --out frontier.jsonl
```
