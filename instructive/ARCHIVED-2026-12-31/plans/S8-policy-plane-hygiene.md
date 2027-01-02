# S8 — Policy-plane hygiene

## Goal
One validator (jsonschema, pinned — not optional-with-subset-fallback), cached loads with mtime/hash invalidation, and the Cog1 manifest schema cache stamped like the others. No silent validation downgrade when a dependency is missing.

## Current state (verified)
- jsonschema is now a core dependency (quick win 8: pyproject dependencies jsonschema>=4.18, [schema] extra kept as alias, Dockerfile pip install -e .). The code has not caught up — every consumer still treats it as optional:
  - policies/loader.py:140-155 validate_against_schema — hand-rolled subset validator _validate (:73) always runs; jsonschema runs additionally only if importable (:146). Subset is not schema: rules the hand validator does not implement pass silently.
  - cog2_eligibility/decision.py:94-156 validate_decision_dict — strict zero-dep validator always; jsonschema double-check 'when installed' (:99-100,148). Has the good cache: _load_schema_cached keyed by (mtime_ns, size) (:55-74) + clear_decision_schema_cache used by batch (batch.py:230). This is the pattern to copy.
  - cog1_intake/manifest.py:41 _load_schema_cached(path) — cached by path only, no mtime/size stamp; validate_manifest (:131) uses jsonschema only 'when installed'.
  - stage_api.py:18-35 — module-global _audit_run_schema_cache, loaded once, never invalidated; fail-closed only when jsonschema present (:24).
  - run_receipt.py:55 validate_receipt — has schema load + version gate; check its cache keying when unifying.
- No load caching at the plane: policies/loader.load_policy (:207) re-reads + re-validates per call; load_policy_bundle (policy_loader.py:276) fans out per load. Batch runs re-parse policies per plugin (mitigated only for the decision schema by batch.py:230 explicit clear).

## Plan
1. One validator: make policies/loader.validate_against_schema the single implementation — jsonschema (Draft202012 via validator_for) mandatory: import at module top, ImportError propagates at import time (core dep now). Delete hand-rolled _validate subset (:73-117) and the 'when installed' branches in decision.py:99-100,148, manifest.py:131-143, stage_api.py:20-24. validate_decision_dict keeps its strict structural checks in addition — they are domain rules, not schema subsets; keep, but route schema validation through the plane loader.
2. Cache with invalidation: one _SchemaCache in policies/loader keyed by (path, mtime_ns, size, sha256) — mtime/size fast path, sha256 on stamp mismatch. All consumers (loader, decision, cog1 manifest, stage_api, run_receipt) use it. Delete decision.py private cache + clear_decision_schema_cache (batch.py call site updates), manifest.py path-only cache, stage_api global.
3. Policy load caching: load_policy memoised on (name, policies_dir, stamp) returning deep-copied dicts (callers mutate — _apply_wordfence_decjan_override pipeline.py:163 does); load_policy_bundle similarly cached per (dir, as_of). Batch loop stops re-validating ~15 JSON files per plugin.
4. Pin: jsonschema>=4.18,<5 in pyproject (core). CI already installs core deps. Note in ENTRY_POINT_MATRIX post-freeze notes.

## Files
policies/loader.py, cog2_eligibility/{decision,policy_loader}.py, cog1_intake/manifest.py, wp_audit_harness/{stage_api,run_receipt,batch}.py, pyproject.toml.

## Tests
- test_policy_isolation, test_cog2_policy_regressions (existing) green.
- New: schema file mutated mid-process (mtime+size same, content differs => sha catches; ordinary edit => stamp catches) — validator sees new schema without restart, on all four consumers.
- New: invalid policy that the old subset validator missed (e.g. additionalProperties / pattern violation) now fails closed.
- Simulated missing jsonschema: import-time failure is the loud path — test via subprocess with import blocked... simpler: unit-test that validate_against_schema has no fallback branch (grep guard).

## Risks
- Removing the zero-dep subset validator removes the 'runs anywhere' property — acceptable: jsonschema is core since quick win 8; Docker/CI install it. Say so in the commit message.
- Cache returning shared dicts: deep-copy on hit (policy files are small; correctness over micro-perf).

## Acceptance
Single validator, mandatory jsonschema, stamp+hash caches everywhere, cached policy loads, no 'when installed' strings left in validators.
