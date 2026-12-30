# EchoGraph Phase 7 fix 1: die-handler termination

## Evidence (authz-safe run, H-288f47325d3f)

- subscriber_valid_nonce: 403, body forbidden JSON then saved JSON
  then 0; sink update_option at eg-fixture-authz-safe.php:25;
  state_effect true.
- subscriber_nonce_absent / invalid: body -1 then forbidden then
  saved then 0; same sink and state effect.
- admin_valid_nonce and all earlier AJAX writers: saved JSON then 0.

## Cause

wp_die() invokes the wp_die_handler / wp_die_ajax_handler callable
and returns to its caller if the callable returns. Stock handlers
die; the agent's recording handler returned, so check_ajax_referer
(-1), wp_send_json_error (forbidden) and wp_send_json_success
(saved) each resumed execution, and admin-ajax.php printed 0.
The guard was effective; the instrumentation bypassed it.

## Fix

patch_die_handler.py makes every return path of the agent's die
handler exit, plus a fall-through exit. Shutdown functions still
run on exit, so event/output capture is preserved. Idempotent;
backup agent.php.bak-phase7-fix1; exits 2 and changes nothing if
no handler is found.

## Invariant for the state-replay pack

A run with guard_response set (or status 403) AND state_effect
true is contradictory evidence: classify inconclusive /
instrumentation_invalid, never confirmed_candidate. Same for a
body containing both success:false and success:true.

## Expected after fix

authz-safe: admin 200 saved (no trailing 0); subscriber valid
403 forbidden only, no sink, state_effect false; subscriber
absent/invalid 403 -1 only, no sink; anonymous blocked;
verdict refuted_candidate, classification guard_effective.
authz-vuln rerun: confirmed_candidate,
missing_capability_and_nonce, bodies without trailing 0.
