# S9 — Reconcile the runtime labs

## Goal
Lab A (MCP-wired, digest-pinned) is declared authoritative in runtime_lab/README.md; the 4 patch_*.py mutators fold into agent.php/__main__.py as recorded config; Lab B data/*.jsonl uncommits; Lab B is pinned or retired — no third state.

## Current state (verified)
- Lab A — runtime_lab/ top level (runner.py, compose.yaml, php.ini): MCP-wired (mcp_server.py:422 wp_audit_runtime_lab_trace, handler :651 via runtime_lab.runner.run_runtime_trace). Digest-pinned and fail-closed: _IMAGE_DIGEST_RE (runner.py:22), refuses non-digest images (:301-304), verifies RepoDigests locally, never pulls (:83-96), validates compose model + container state before running (:129-198). Gated by WP_AUDIT_RUNTIME_LAB_ENABLED + WP_AUDIT_ALLOWED_ROOTS + confirm_execution=true (README.md:10-17). README describes Lab A only — it never mentions the echograph sub-lab = the unreconciled part.
- Lab B — runtime_lab/echograph/: a second lab sharing the tree: agent.php, mu-plugin, 6 docker-compose variants (eg-fixture safe/vuln authz/xss, safe, default), seed.sh, state-hash.php, tests. Consumed (loosely) by echograph coverage/sandbox (coverage.py:3 'runtime_lab/runner remains the executor', sandbox.py:4) but with its own compose/agent assumptions.
- Committed run data (Lab B): echograph/data/{events,ledger}.jsonl, manifest.json, state-hash.php — tracked in git (ls-files verified). These are outputs, not fixtures.
- 4 patch mutators (echograph/patch_*.py, each main() + patch_*_text): patch_die_handler.py (handler rewriting, :183), patch_dispatch_priority.py (:19), patch_state_replay.py (:57), patch_uopz_exit.py (:45, also patches Dockerfile + tests). They mutate agent/compose text in place, unrecorded — run them twice and the lab differs with no trace of why.
- PHASE7_FIX1.md documents one historical patch incident — evidence the mutator approach already bit once.

## Plan
1. Declare Lab A authoritative in runtime_lab/README.md: new section 'Which lab?' — Lab A (this dir runner.py) is the supported path; echograph/ is Lab B, status pinned-or-retired per step 4. Lab B own README.md gets a matching banner linking up.
2. Fold the mutators into recorded config: for each patch_*.py, land its transformation as (a) a permanent edit to agent.php/compose/Dockerfile where the patched state is simply correct, or (b) a named feature-flag section in agent.php (e.g. EG_DIE_HANDLER_MODE) + compose env, recorded in the run manifest. Delete the 4 patchers. PHASE7_FIX1.md content folds into agent.php comments.
3. Uncommit Lab B data: git rm --cached runtime_lab/echograph/data/*, gitignore runtime_lab/echograph/data/, add a seed.sh-driven regeneration note (seed.sh already exists — verify it recreates an empty/valid data dir; the committed jsonl contents are not fixtures any test reads — grep to confirm before untracking).
4. Pin or retire Lab B (decide by evidence, one commit):
   - Pin if echograph differential tests (cog4 echograph_runner lab path, tests/test_runtime_lab_runner_security.py scope) actually drive Lab B compose variants: pin both images by digest in each compose file the way Lab A does, route startup through Lab A runner validation, and delete the variants nothing launches (likely most of the 6).
   - Retire if nothing live launches it: move echograph/ -> experimental/echograph-lab/ with a README stating Lab A replaced it. (coverage.py / sandbox.py docstrings updated either way.)
5. One lab entry point: whichever survives, run.sh + MCP tool are the only doors; direct compose invocation documented as unsupported.

## Files
runtime_lab/{README.md,runner.py,echograph/,mu-plugin/}, wp_audit_harness/{mcp_server,echograph/coverage,echograph/sandbox}.py, .gitignore.

## Tests
test_runtime_lab_runner_security (existing) green; Lab A refusal paths unchanged. New: grep guard — no patch_*.py in runtime_lab, no tracked data/*.jsonl, agent.php contains the folded behaviours (fixture run produces same trace shape as pre-fold Lab B run — compare against a pre-change golden trace captured before step 2).

## Acceptance
README declares one authoritative lab; mutators gone, behaviour in recorded config; data/*.jsonl untracked; Lab B pinned-by-digest or in experimental/ — stated, not implied.
