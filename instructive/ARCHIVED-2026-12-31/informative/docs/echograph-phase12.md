# EchoGraph Phase 12: triage the survivor

Phase 11 corpus result: 248 candidates, 1 in_scope,
196 in_scope_weak, 51 out_of_scope_actor. Name control:
full 3, prefixed 6, embedded 2, allowlisted 6,
value_only 231. The survivor:

    xagio-seo admin_post_xagio_import_options
    update_option($xagio_key, ...) at
    modules/settings/models/xagio_settings.php:1057
    actor subscriber, guard nonce:xagio_nonce,
    source import_options_file

That is a settings-import loop. Whether it is a real
subscriber arbitrary-options-update depends entirely on
where xagio_nonce is minted. If only on manage_options
settings screens, a subscriber cannot obtain it and the
candidate dies at reachability. If it is localized on a
profile/frontend screen, it is live.

## Triage extractor

    py -m wp_audit_harness.echograph.candidate_extractor \
        --plugins-dir ..\..\plugins \
        --candidates candidates.jsonl \
        --candidate-id cand-39869398caeb0f5f

Prints the registration, the handler excerpt around the
sink, and every minting site for each guard nonce
(wp_create_nonce / wp_nonce_field / wp_nonce_url) with
the enclosing function, its hook/menu registrations and
menu capability, and capability checks inside the minting
function, plus an exposure hint. Paste the whole output.

## Resolution honesty fixes from the Phase 11 summary

- Ambiguous permission callbacks: array($this->handler,
  'check_permissions') no longer borrows an unrelated
  same-named method (gpt3-ai candidates were marked
  anonymous this way). Class hints from array('Class',
  'method'), Class::class, and 'Class::method' are used;
  otherwise ambiguity is permission_unresolved.
- Guard dominance: negated terminating branch, positive
  branch containing the sink, $can = current_user_can()
  assignment form, and or-die all count (wpvivid guards
  were marked non-dominating).
- Option-name resolution through variable assignment,
  class constants, define(), and property defaults,
  plugin-wide when unambiguous (funnelkit $began,
  Registry::REPORTED_OPTION, $this->adminOptionsName).
- Summary top is deduped by sink with sink_entrypoints
  count and unique_sinks total, so one helper sink reached
  from 8 REST routes is one row.

## Run

Merge zip, then:

    py -m unittest discover -s tests -p "test_echograph_*.py" -v
    py -m wp_audit_harness.echograph.candidates --plugins-dir ..\..\plugins --installs installs.json --out candidates.jsonl
    py -m wp_audit_harness.echograph.candidate_extractor --plugins-dir ..\..\plugins --candidates candidates.jsonl --slug xagio-seo --entrypoint xagio_import_options

Expect 185 tests. Candidate IDs may shift for entries
whose option name now resolves; slug+entrypoint lookup
avoids that.
