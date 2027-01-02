# Phase 15: weak frontier

Phase 14 left `in_scope: 0` with 174 `in_scope_weak` candidates. This pack
collapses duplicates, re-ranks by guard state and option relevance, caps
per plugin, and adds a zip reader for handler inspection.

Files:
- `wp_audit_harness/echograph/frontier.py`
- `wp_audit_harness/echograph/zipshow.py`
- `tests/test_echograph_phase15.py`

Run:
```
py -m unittest tests.test_echograph_phase15 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 30 --out frontier.jsonl
```
