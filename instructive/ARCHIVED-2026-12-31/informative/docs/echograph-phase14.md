# EchoGraph Phase 14: selection taint and cap resolution

## The last in-scope candidate was three false positives

add-to-cart ai_use survived Phase 13 with name_control full.
Reading handle_use() killed it three independent ways:

1. $key iterates $pairs, and every branch assigns $pairs an
   array whose keys are literals or option_key() calls.
   Foreach key over a fixed key set is allowlisted.
2. $s = $saved['list'][$i] where $i is absint($_POST['i'])
   and $saved is a server-side transient. A tainted index
   into an untainted array is selection, not content
   control. Taint no longer propagates through index
   expressions on untainted bases (chained indexes too).
   $_POST['x'] and $tainted[$i] still taint.
3. guard() checks current_user_can(Admin::cap()) and
   cap() returns a literal. Capability detail now resolves
   method-call returns, apply_filters defaults
   (translatepress shape), and class-scoped constants
   (self::CAP_MANAGE with the handler class threaded
   through; two classes defining the same constant no
   longer poison each other).

Also: dynamic nonce detail (ai_*) now recorded from guard
helpers, not just inline checks; triage no longer prints
allowlist sources for non-allowlisted candidates (the
lib/facts/ask/lower noise).

## Expected corpus movement

- add-to-cart ai_use: in_scope -> out_of_scope_actor,
  name allowlisted with literal keys. That should take
  in_scope to 0 on this corpus slice.
- translatepress trp_language_switcher_save and the aipkit
  dynamic-cap candidates: capability resolves to its
  literal, likely out_of_scope_actor where dominating.
- Remaining weak top: advanced-iframe anonymous nonce
  value_only (triage the nonce minting sites), funnelkit
  webhook value_only (signature verification is not yet a
  guard kind; triage before believing it).

## Run

```
py -m unittest tests.test_echograph_phase14 -v
py -m wp_audit_harness.echograph.candidates --plugins-dir ..\..\plugins --installs installs.json --out candidates.jsonl
py -m wp_audit_harness.echograph.scope candidates.jsonl
py -m wp_audit_harness.echograph.candidate_extractor --plugins-dir ..\..\plugins --candidates candidates.jsonl --slug advanced-iframe
py -m wp_audit_harness.echograph.candidate_extractor --plugins-dir ..\..\plugins --candidates candidates.jsonl --slug funnelkit-stripe-woo-payment-gateway
```

Note scope takes the records file positionally; there is
no --candidates flag. And xagio triage said candidate not
found because no candidate carries that exact slug
anymore; check the slug in candidates.jsonl if you want
its weak row.
