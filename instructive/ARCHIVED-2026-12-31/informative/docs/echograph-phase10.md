# EchoGraph Phase 10: options candidate adapter

Corpus after Phase 9: 59 plugins at or above 1,000 installs.
This adapter scans those zips for reachable options-family
sinks and emits normalized candidates for the scope gate.

## What it resolves

- Entrypoints: wp_ajax_ / wp_ajax_nopriv_, admin_post_ /
  admin_post_nopriv_, register_rest_route with
  permission_callback.
- Callbacks: string functions, array($this/Class, 'method'),
  Class::method strings, inline closures, across files.
- One level of helper expansion: handler passes request data
  to a helper that sinks it.
- Taint: superglobals, REST get_param, php://input, through
  assignments and foreach key/value.
- Guards before the sink: capability and nonce. Dominance is
  heuristic (if-condition or check_*_referer counts, bare
  assignment does not). Dynamic proof still decides.

Sink strength follows Phase 8: attacker-controlled option
name (arg 0) is arbitrary; value into a sensitive option
(default_role, admin_email, siteurl, ...) is sensitive_value;
other value-only writes are in_scope_weak.

Vendor, tests, and node_modules are skipped. Zips below the
installs threshold are skipped using installs.json.

## Run

    py -m wp_audit_harness.echograph.candidates --plugins-dir ..\..\plugins --installs installs.json --out candidates.jsonl

Summary prints plugins_scanned, entrypoints,
handlers_resolved, candidates, in_scope, in_scope_weak,
out_of_scope_actor, and the top 25 by scope score with entry
point, sink site, and option name.

Cross-check with the scope gate directly:

    py -m wp_audit_harness.echograph.scope candidates.jsonl --installs installs.json --out scoped.json

## Apply

Merge zip into repo root, then:

    py -m unittest discover -s tests -p "test_echograph_*.py" -v

Expect 173 tests (163 + 10). The candidate schema origin enum
gains echograph_adapter.
