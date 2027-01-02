# Phase 15.7: guard semantics

Baseline matches the local tree (`candidates.py` 2,337 lines,
`frontier.py` 458, `scope.py` 444, `compiler.py` 491,
`models.py` 80, `triage.py` 393).

Principle: price the guard that actually runs. Every kill is
proof-shaped; an unproven variant stays in the frontier with a
`guard_state` naming why.

## Shapes fixed

1. **Capability filter**: `apply_filters('tag',
   current_user_can(...))` is a capability guard under the
   default configuration, in positive, negated-terminating,
   assigned-variable, and `|| wp_die()` forms. If the plugin
   itself registers a callback for that tag that provably
   returns true (`__return_true`, literal-true return), the
   guard is recorded non-dominating with
   `via=apply_filters_overridden` and the candidate stays.
   `cap || force` and `!cap && force` terminating shapes also
   stay: implication is boolean-aware, not needle-based.

2. **Dynamic filter tag as sink name**:
   `update_option(apply_filters($_POST['tag'], 'x_settings'),
   ...)` resolves to the fixed default when no registration in
   the plugin can match the tag; taint in the tag selects a
   callback, it is not content. A tainted default stays full
   name control. Registered callbacks with literal returns
   produce an allowlist; an allowlist containing a sensitive
   core option (`default_role`, `users_can_register`,
   `admin_email`, `siteurl`, `home`, `template`,
   `stylesheet`, `active_plugins`) prices `in_scope`, not weak.

3. **Nonce exposure**: a nonce minted only behind an above-low
   capability (menu capability, dominating cap check, or
   admin-only caller chain) is `exposure=admin_only`,
   `guard_state=nonce_admin_only`, verdict
   `out_of_scope_actor`, with `mint_caps` and `mint_sites`
   recorded. Frontend/shortcode minting and low-capability
   (`read`) minting stay `nonce_only`. Dynamic nonce actions
   resolve through `$this->identifier` property defaults and
   class constants, so background-process
   `check_ajax_referer($this->identifier, 'nonce')` records
   the real action instead of nothing.

4. **Token / HMAC guards**: strict comparison, `hash_equals`,
   and typed loose header comparison against a server-side
   secret are dominating token guards
   (`guard_state=token_guard`, scope actor `above_low`,
   compiler expectation `token`). Fail-closed proof rules:
   - strict: fails closed unless the secret has a public or
     empty literal default;
   - `hash_equals` / loose: requires a nonempty-secret proof
     or a nonempty-provided proof on the path where the
     comparison holds (either polarity), otherwise
     `token_guard_unproven` and the candidate stays;
   - loose comparison against untyped `$_POST` stays
     unproven (type juggling);
   - hardcoded literal tokens are not guards.
   Derived secrets resolve: `sha1($payload . $psk)`,
   `hash_hmac(..., $secret)` with the secret from a credential
   option (`sg_psk` included). Guard helpers resolve through
   object property chains (`$this->api_service->authenticate()`
   where the constructor assigns `new Api()`), scoped to the
   registering class family.

5. **Shared REST permission callbacks**: endpoint lists and
   shared `$args` variables resolve; the callback resolves
   through the registering class (ancestors, traits, typed
   properties), not by bare method name. A conditional
   `return true` bypass makes the capability non-dominating;
   the actor becomes `anonymous` only when the bypass needs
   no login (a bypass behind `is_user_logged_in()` keeps a
   low authenticated actor). Token and capability-filter
   permission bodies price like handler guards.

6. **Method-dispatch helper findings**: a handler that
   dispatches to a method reading its own request source
   (`maybe_handle()` -> `$this->handle()`) now produces the
   sink finding, resolving abstract methods to subclass
   overrides, with guards before the dispatch call attached.

## Downstream pricing

- `frontier.py`: `token_guard` / `nonce_admin_only` verdict
  `out_of_scope_actor`, score -25; `token_guard_unproven`
  score -8; guard strings carry exposure and fails-closed.
- `scope.py`: dominating token and admin-only nonce set
  actor requirement `above_low` with reasons.
- `compiler.py` / `models.py`: guard expectations `token`
  and `nonce_admin_only`.
- `triage.py`: menu registration kinds completed; nonce
  exposure/mint data carried through.

## Tests

`tests/test_echograph_phase157.py`, 28 tests, all passing
against the patched tree:

```powershell
python -m unittest tests.test_echograph_phase157 -v
```

Then run the full echograph suite before trusting corpus
numbers; candidate counts will move in both directions
(token/capability-filter/nonce kills down, method-dispatch
recall up).
