# EchoGraph Phase 13: allowlist resolution

## Why

Triage of the last in-scope survivor (xagio import) showed a
real allowlist the classifier missed:

```php
$allowed_options = self::exportOptionKeys();
foreach (...) {
    if (!in_array($xagio_key, $allowed_options, TRUE)) {
        continue;
    }
    update_option($xagio_key, $xagio_value);
}
```

`in_array` against a variable was not recognized, so the name
classified `full`. The nonce was in fact reachable
(`login_form`, frontend review form), so the allowlist was
the only thing standing between this and arbitrary options.
It held. Name control is now `allowlisted` with the resolved
key list; scope downgrades it to weak unless the list
contains a sensitive option.

A second candidate surfaced under Phase 12 dominance rules
(add-to-cart-button-labels, `admin_post_..._ai_use`,
`capability:edit_post (non-dominating)`). The likely shape
is a per-item `continue` guard inside the import loop, which
Phase 12 did not count as a terminator. Phase 13 does.

## Changes

candidates.py
- `_allowlist_for(var, body, sink_offset, functions)`:
  recognizes `in_array` / `array_key_exists` / `isset`
  checks against inline arrays, variables, and helper calls,
  but only when the check dominates the sink (negated
  terminating branch before it, or sink inside the positive
  branch, including via `$ok = in_array(...); if (!$ok)`).
  An unused `in_array` result no longer constrains: that
  check is dead code and the optimizer removes it.
- Allowlist contents resolve through variable assignment,
  `self::method()` return arrays, `array_keys(self::defaults())`
  (keys, not values), and one level of delegation. Unknown
  sets stay `[]`: allowlisted, contents unread.
- `name_control.allowlist_source` records the source
  expression for triage.
- `continue` / `break` / `wp_send_json_success` are guard
  terminators (loop-scoped dominance).
- Dynamic nonce actions record a `prefix*` detail
  (`check_admin_referer('ai_use_' . $id)`), and dynamic
  capabilities resolve through property/constant symbols
  (`current_user_can($this->capability)`) or record
  `dynamic:<expr>` / `prefix*`.

scope.py
- Unresolved dynamic capability guards no longer raise the
  actor floor by themselves; they add a reason line. A
  resolved property capability (manage_options) still does.

triage.py
- Allowlist source definition excerpt (the
  `exportOptionKeys()` body) printed before the handler.
- Dynamic nonce prefixes search minting sites with
  concatenation; `login_form` and friends report
  anonymous-reachable; form/template files hint
  frontend-rendered; minting helpers with no registration
  get one level of callers with their registrations.

## Expected corpus movement

- xagio import: in_scope -> in_scope_weak (allowlisted,
  keys resolved; verify none are sensitive in triage).
- add-to-cart ai_use: in_scope -> out_of_scope_actor if the
  edit_post guard is the continue-in-loop shape; triage it
  either way, the nonce is dynamic (`alg_wc_atcbl_ai_*`).
- divitorque permission closure: capability resolves via
  property if the default is unique plugin-wide.

## Run

```
py -m unittest tests.test_echograph_phase13 -v
py -m wp_audit_harness.echograph.candidates --plugins-dir ..\..\plugins --installs installs.json --out candidates.jsonl
py -m wp_audit_harness.echograph.scope --candidates candidates.jsonl
py -m wp_audit_harness.echograph.candidate_extractor --plugins-dir ..\..\plugins --candidates candidates.jsonl --slug xagio
py -m wp_audit_harness.echograph.candidate_extractor --plugins-dir ..\..\plugins --candidates candidates.jsonl --slug add-to-cart-button-labels-for-woocommerce
```
