# S1 — One eligibility decision, one home

## Goal
Exactly one code path decides CLEAR / REVIEW / PARK for a finding. Every other evaluator family is deleted, and unknown is a first-class tri-state everywhere — never collapsed to 0, falsy, or a default tier. This is the highest accuracy-per-line change left: divergent unknown-handling is a wrong PARK/REVIEW waiting to happen.

## Current state (verified against the working tree, HEAD 9a7bb39)
Largely landed but uncommitted — this plan is now mostly review + finish:

- Canonical gate exists: cog6_export/scope_engine/gate.py — evaluate_scope with a documented tri-state contract (gate.py:3-18): unknown installs → REVIEW INSTALLS_UNKNOWN, never PARK, never CLEAR; explicit 0 installs is data and parks on floors. ScopeDecision (gate.py:50) carries reasons + unknown_fields, stamped into the packet/summary → run receipt.
- Single alias table: policies/constants.py:102 COG2_TO_SCOPE_ALIASES (~90 entries). Duplicate keys impossible by construction; pinned human choices documented at constants.py:95-101 (priv_esc -> privilege_escalation_admin, auth_bypass -> auth_bypass_admin) — the old scope_routing.py duplicates silently lost to last-key-wins.
- Thin adapter: cog6_export/scope_routing.py (213 lines changed in tree) only builds DTOs -> calls the gate -> applies router.route exclusivity + ledger. No decision logic of its own.
- Deleted in working tree (unstaged): scope_engine/wordfence.py, patchstack.py (typed evaluators), wordfence_policy.py, patchstack_policy.py (dict evaluators), json_policy.py (orphan), hints.py.
- Kept intentionally: models.py DTOs, router.py exclusivity, ledger.py, taxonomy.py, submission builders.
- Guards already written: tests/test_evaluate_scope_gate.py (untracked) — installs unknown/0/pass, unknown-never-PARKs property test, no installs-collapse pattern in package, exactly one evaluator definition, deleted families gone, old entrypoints unimportable, no duplicate keys (AST scan), pinned aliases, alias table single home.

## Remaining work
1. Review the uncommitted diff as one unit before committing: gate.py (untracked), deletions, scope_routing.py, constants.py, cog2_eligibility/{decision,policy_loader}.py, tests/test_scope_routing.py, tests/test_evaluate_scope_gate.py. The earlier parallel work was deliberately kept out of the quick-wins commit 9a7bb39.
2. Close the Cog6-or-0 cliff in the survivor: audit every 'or 0' / falsy-default in gate.py and scope_routing.py against the tri-state table. Any field where None and 0 produce the same outcome is the cliff reappearing. (_xp_zero at gate.py:95 already branches on is-not-None — verify the rest the same way.)
3. Confirm Cog2 JSON is the policy source: gate reads floors via cog2_eligibility.policy_loader.load_policy_bundle; bundle.policy_version is hash-stamped on the decision. Remove any remaining hardcoded floor that duplicates JSON (check WORDFENCE_TIERS at gate.py:36 against policies/wordfence-normal.json — keep tiers only if JSON cannot express them, and say so in a comment).
4. Evidence starvation is out of scope here (that is S4/dynamic evidence): unknown fields must stay reported, not papered over.

## Files
- cog6_export/scope_engine/gate.py — canonical decision (keep, review)
- cog6_export/scope_routing.py — adapter only
- policies/constants.py:102 — alias table
- cog6_export/scope_engine/__init__.py — exports evaluate_scope, CLEAR/REVIEW/PARK
- Delete (already in tree): wordfence.py, patchstack.py, wordfence_policy.py, patchstack_policy.py, json_policy.py, hints.py

## Tests
- tests/test_evaluate_scope_gate.py (written) + tests/test_scope_routing.py (existing per-class routing matrix) + tests/test_policy_isolation.py
- Add: property test that for every field in the tri-state table, unknown input => decision REVIEW with the field in unknown_fields.
- Add: receipt assertion — a packet from an unknown-installs plugin carries unknown_fields [installs] end-to-end into run_receipt.json.

## Risks
- router.py exclusivity and ledger.py fingerprint assume per-program eligible/ineligible/unknown statuses — ScopeDecision.status (gate.py:68) preserves that shape; do not change it without updating both.
- Pinned alias changes are policy judgements: priv_esc/auth_bypass pins require updating PINNED_ALIASES in the same commit.

## Acceptance
One evaluate_scope definition in the tree (grep-proven), deleted families unimportable, alias table single-homed, unknown never parks, tests green, committed as one reviewed unit.
