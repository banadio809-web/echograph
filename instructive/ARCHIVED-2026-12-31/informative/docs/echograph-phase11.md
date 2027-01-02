# EchoGraph Phase 11: candidate precision pass

Phase 10 corpus scan: 59 plugins, 1,221 entrypoints,
1,082 handlers resolved, 253 candidates, 15 in_scope,
200 in_scope_weak, 38 out_of_scope_actor. The top of the
list was dominated by likely false positives. This pass
classifies instead of guessing.

## Name control classification

Every arg-0 candidate now carries name_control:

- full: attacker controls the whole option name
  (direct superglobal, foreach key, sanitize_key wrapper,
  helper parameter). Strength arbitrary, in_scope.
- prefixed / suffixed / embedded: fixed text glued on via
  concat, sprintf, or interpolation, e.g.
  'xagio_' . $type or "wpdevart_page_{$page}".
  Strength prefixed, in_scope_weak. Arbitrary options
  such as default_role are unreachable.
- allowlisted: in_array / array_key_exists / isset map /
  switch / ternary literals check the name first.
  in_scope_weak unless the allowlist itself contains a
  sensitive option.
- constrained: absint/intval/md5/hash/cast on the name.
- unknown: taint passes through an unresolved transform.
  Strength potential, stays in_scope for manual review.

Assignment chains are followed, so $name = 'pre_' .
$_POST['type']; update_option($name, ...) classifies as
prefixed, not full.

## Guard resolution

- REST permission_callback methods and closures are
  resolved; current_user_can inside becomes a dominating
  capability guard. Unresolvable permission callbacks are
  flagged permission_unresolved and confidence is cut.
- REST namespace/route expressions resolve through
  variables, $this->property, class constants, and
  define() in the same file, so /save_site_option gains
  its real namespace.
- Guard helpers: a handler calling $this->verify_request()
  where the helper checks capability and dies, or
  if (!$this->can_manage()) return;, now counts as a
  dominating guard.

## Scope fixes

- Sensitive-option matching is exact on the option name.
  Previously a source param named templateName matched
  the sensitive option "template" by substring, which is
  how xagio-seo template writes ranked as sensitive_value.
- vendor_prefixed/ and any vendor* path segment are
  skipped, not just vendor/.

## Summary additions

name_control_counts, in_scope_by_plugin, and per-top-entry
name_control, name_expr, guards, permission_callback, and
permission_unresolved, so triage happens from the summary
alone.

## Run

Merge zip into repo root, then:

    py -m unittest discover -s tests -p "test_echograph_*.py" -v
    py -m wp_audit_harness.echograph.candidates --plugins-dir ..\..\plugins --installs installs.json --out candidates.jsonl

Expect 180 tests (173 + 7). The in_scope count should
drop sharply; whatever survives with name_control full or
unknown and no dominating capability guard is the real
sandbox queue.
