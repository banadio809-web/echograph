# EchoGraph Phase 8: slow-down scope targeting

Window: 2026-12-15 to 2027-01-15. Only High Threat classes in
plugins/themes with 1,000+ active installs, exploitable by
unauthenticated or low-level authenticated attackers.

## Scope categories and proof status

| Category | Sink family | EchoGraph proof today |
| --- | --- | --- |
| Arbitrary options update | update_option and kin | Proven: state differential + O6 replay |
| Privilege escalation to admin | set_role, add_cap, capabilities meta, default_role chain | State differential variant; needs role oracle |
| Auth bypass to admin | wp_set_auth_cookie, switch_to_user | Needs session oracle |
| Arbitrary PHP upload | move_uploaded_file, wp_handle_upload, file_put_contents | Needs file canary oracle |
| Arbitrary PHP read | readfile, file_get_contents | Needs canary content oracle |
| Arbitrary PHP deletion | unlink, wp_delete_file | Needs canary file oracle |
| RCE | eval, system family, include | Needs command canary oracle |

SQLi and XSS differentials stay as regression fixtures; they do
not count in the window.

Options nuance: arg 0 control is arbitrary options update.
Value-only writes count when the option is sensitive
(users_can_register, default_role, admin_email, siteurl, home,
template, stylesheet, active_plugins); the scope gate marks
other value-only writes in_scope_weak for manual review.

## Scope gate

    py -m wp_audit_harness.echograph.scope candidates.jsonl --installs installs.json --out scoped.json

installs.json is {slug: active_installs}. Unknown installs yield
needs_installs_enrichment, never in_scope. Actor floor comes from
nopriv entrypoints, open permission callbacks, declared actor,
and dominating capability guards. Ranking: category weight,
anonymous over subscriber, arbitrary over potential, installs,
static confidence.

## Dispatch observer fix

agent.php registered the dispatch observer at PHP_INT_MAX, after
the terminating handler, so dispatch was always empty. The
patcher moves it to -PHP_INT_MAX. Anonymous ajax with no nopriv
handler still shows empty dispatch; core dies before the hook,
which is itself the blocking evidence.

## Apply

Merge zip into repo root, then:

    py runtime_lab\echograph\patch_dispatch_priority.py
    py -m unittest discover -s tests -p "test_echograph_*.py" -v

Expect 147 tests (132 + 15). Agent change needs a container
recreate to take effect in the sandbox.

## Next builds in window order

1. Installs enrichment for fetched plugins (WordPress.org
   plugin_information active_installs into fetcher state).
2. Candidate adapters for the six unproven sink families,
   options first since the differential already exists.
3. Fixture pairs + oracles per category, privesc next because
   it reuses the state differential shape.
