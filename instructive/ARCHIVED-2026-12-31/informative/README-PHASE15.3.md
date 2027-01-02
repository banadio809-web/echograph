# Phase 15.3: effective actor, strong fix, entrypoint groups

Actor is entrypoint reachability, so a dominating capability above
subscriber level now makes the candidate out_of_scope_actor. Strong
name control requires an unresolved, source-derived name expression;
a resolved option name is weak however the sink arg is indexed.
Summary top is now entrypoint groups with sink_count and option_names,
since one handler read decides all of its sinks.

Run:
```
py -m unittest tests.test_echograph_phase153 -v
py -m wp_audit_harness.echograph.frontier candidates.jsonl --top 30 --out frontier.jsonl
```
