# EchoGraph Phase 7

Stored O6 replay, authz actor/nonce differential, and a
compiler fix the authz pair needs.

## What changed

- `stored.replay_stored_minimized`: fresh login, benign
  write/read, probe write/read, chunk-trim (8/4/2/1) the
  suffix after the token while the reader echo stays in a
  breakout state. O6 supported plus prior O1-O5 gives
  verdict `confirmed`. Bundle carries a curl sequence
  (cookie jar + harvested nonce), not a single curl.
  CLI: `replay ... --stored`.
- `state.run_state_differential`: five attempts, one token
  each. Admin valid-nonce control, subscriber valid/absent/
  invalid nonce, anonymous absent. Any subscriber write
  proves missing capability; absent/invalid write also
  proves missing nonce. Admin writes + all subscriber
  blocked = `refuted_candidate`, classification
  `guard_effective`. CLI: `run ... --state`.
- Compiler: an unjoined storage writer (authz: no reader
  candidate) now keeps its `storage_container` as
  `storage_chain`, so the manifest `storage_observe`
  includes `option:eg_fixture_notice_message` and the agent
  emits storage_write events. This changes authz hypothesis
  IDs. Recompile hypotheses.json. SQLi/XSS IDs unchanged.
- Compose overrides for both authz fixtures.

## Live sequence

Tests first (expect 107):

    py -m unittest discover -s tests -p "test_echograph_*.py" -v
    py -m wp_audit_harness.echograph compile tests\fixtures\echograph\candidates.example.jsonl --out hypotheses.json

### 1. Stored replay, xss-vuln (O6)

    py -m wp_audit_harness.echograph manifest hypotheses.json --slug eg-fixture-xss-vuln --out runtime_lab\echograph\data\manifest.json
    cd runtime_lab\echograph
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-xss-vuln.yml up -d --force-recreate wordpress
    docker compose exec wordpress wp plugin activate eg-fixture-xss-vuln --allow-root
    Remove-Item data\events.jsonl,data\ledger.jsonl -ErrorAction SilentlyContinue
    cd ..\..
    py -m wp_audit_harness.echograph replay hypotheses.json --slug eg-fixture-xss-vuln --stored --run run-xss-vuln.json --events runtime_lab\echograph\data\events.jsonl --ledger runtime_lab\echograph\data\ledger.jsonl --out replay-xss-vuln.json

Expect verdict `confirmed`, O6 supported, minimized probe
shorter than the full html variant. Each trim attempt is a
write plus a read, so this takes longer than a run.

### 2. Authz vuln

    py -m wp_audit_harness.echograph manifest hypotheses.json --slug eg-fixture-authz-vuln --out runtime_lab\echograph\data\manifest.json
    cd runtime_lab\echograph
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-authz-vuln.yml up -d --force-recreate wordpress
    docker compose exec wordpress wp plugin activate eg-fixture-authz-vuln --allow-root
    docker compose exec wordpress wp user get eg_administrator --field=roles --allow-root
    docker compose exec wordpress wp post list --post_type=page --name=eg-notice --field=ID --allow-root

Only if the user get fails (do not re-create an existing
user; that fatal is WP-CLI noise):

    docker compose exec wordpress wp user create eg_administrator eg_administrator@sandbox.local --role=administrator --user_pass=eg-sandbox-only --allow-root

Only if the post list is empty:

    docker compose exec wordpress wp post create --post_type=page --post_title="EG Notice" --post_name=eg-notice --post_status=publish --post_content="[eg_fixture_notice_form][eg_fixture_notice]" --allow-root

Then:

    Remove-Item data\events.jsonl,data\ledger.jsonl -ErrorAction SilentlyContinue
    cd ..\..
    py -m wp_audit_harness.echograph run hypotheses.json --slug eg-fixture-authz-vuln --state --events runtime_lab\echograph\data\events.jsonl --ledger runtime_lab\echograph\data\ledger.jsonl --out run-authz-vuln.json

Expect `confirmed_candidate`, classification
`missing_capability_and_nonce`, subscriber attempts
`state_effect: true`, anonymous false. Note
subscriber_valid_nonce will show `nonce_harvested: false`
because the vuln form has no nonce field; that is expected.

### 3. Authz safe

    py -m wp_audit_harness.echograph manifest hypotheses.json --slug eg-fixture-authz-safe --out runtime_lab\echograph\data\manifest.json
    cd runtime_lab\echograph
    docker compose exec wordpress wp plugin deactivate eg-fixture-authz-vuln --allow-root
    docker compose -f docker-compose.yml -f docker-compose.eg-fixture-authz-safe.yml up -d --force-recreate wordpress
    docker compose exec wordpress wp plugin activate eg-fixture-authz-safe --allow-root
    docker compose exec wordpress wp plugin list --status=active --field=name --allow-root
    Remove-Item data\events.jsonl,data\ledger.jsonl -ErrorAction SilentlyContinue
    cd ..\..
    py -m wp_audit_harness.echograph run hypotheses.json --slug eg-fixture-authz-safe --state --events runtime_lab\echograph\data\events.jsonl --ledger runtime_lab\echograph\data\ledger.jsonl --out run-authz-safe.json

Expect `refuted_candidate`, classification
`guard_effective`, admin `state_effect: true`,
subscriber_valid_nonce guard_response `json_error`,
absent/invalid `wp_die_-1`.

## Not in this phase

Authz O6 (state minimized replay) stays pending. That is
the last obligation gap across the three pairs.
