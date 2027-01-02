# Phase 15.4: manual triage overlay and guard detail counts

frontier accepts --triage triage.json. Entries match by candidate_id
or plugin_slug plus entrypoint. manual_kill groups leave the top list
and are reported under manual_kills with their reason; manual_pending
and manual_live annotate in place. Summary also gains
guard_detail_counts over weak candidates, which names the exact
capabilities and nonces behind each guard state.

Run:
```
py -m unittest tests.test_echograph_phase154 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 30 --triage triage.json --out frontier.jsonl
```
