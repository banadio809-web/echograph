# Particle-1 Worklog

## Active session
- Agent: Particle-1
- Date: 2026-12-28
- Status: active
- Scope: EchoGraph / Cog 7 / EchoSpider stream consolidation

## Completed milestones

### [2026-12-28] Cog 7 seven-system layer
- Added `cog7_seven/` graph contract, adapters, obligations, closure.
- Added `scanner_bridge.py` mapping Go/PHP scanner findings to EchoGraph
  candidate schema + obligations.
- Added `candidate_pipeline.py` resumable scanner findings → candidates +
  obligations with bookmark.
- Added EchoGraph pipeline wiring: `--scanner-bridge`, `--scanner-*` flags,
  and pipeline summary/count fields.
- Fixed empty `taint_sources` crash in scanner bridge; all 436 initial plugins
  reprocessed; tests added.

### [2026-12-28] EchoSpider phase 0–2 slice
- `tools/echospider/daemon` Go daemon: `activate`, `introspect`, `explore`.
- `tools/echospider/workers` TypeScript + Playwright worker (role contexts,
  streaming events, canary interaction).
- `tools/echospider/php/echospider-introspection.php` mu-plugin.
- `tools/echospider/fixtures/echospider-fixture` subscriber-visible nonce fixture.
- `cog7_seven/echospider.py` event validation, fingerprints, exposure labeler.
- `cog7_seven/echospider_pipeline.py` streamline: activate → explore → labels →
  static join → obligations → claim graph.
- Integrated `--echospider` flags into `wp_audit_harness` CLI/pipeline.

### [2026-12-28] Fast probe + upgrades
- Added `cog7_seven/echospider_fast.py` — HTTP-only role probe with activation,
  admin page discovery, multiple roles, script/localized nonce extraction.
- Added `cog7_seven/echospider_batch.py` Playwright deep batch.
- Created lab accounts for contributor/author/editor.
- Validated fixture: 1 label → 1 joiner without Chromium.

### [2026-12-28] Docs + tests
- `SYSTEM_OVERVIEW.md` written and saved to Agent Drive.
- Full test suite last full run: 844 passed, 3 skipped (later added the empty
  `taint_sources` regression test).

## Current status (as of this entry)

| Runner | Progress |
|---|---|
| Go/PHP scanner corpus | stopped at 1,350 / 3,156 plugins, 9,926 findings |
| Candidate pipeline | 632 plugins, 4,818 candidates, 4,818 obligations |
| EchoSpider fast probe | 120 / 780 plugins, 0 labels, 0 joiners, 5 errors (bg-11 running) |

Artifacts:
- `EchoGraph Testing/go_scan/` — findings, summaries, progress
- `EchoGraph Testing/cog7_candidate_pipeline/` — candidates, obligations, bookmark
- `EchoGraph Testing/echospider_fast/` — probe outputs, joiners, bookmark

## In progress
- EchoSpider fast probe batch (bg-11) with page discovery + all roles.
- Waiting for first real exposure joiners on corpus plugins.

## Next planned
1. Make EchoSpider joiner yield real: REST route probing, deeper menu/page
   discovery, concrete action names from wildcards, coverage metrics.
2. Add Docker-down detection + auto-restart and failure classification to batch
   runner so plugins are not incorrectly marked processed.
3. Unified `joined_signals` table/file with static candidate + exposure label +
   obligation + score.
4. Closure/proof binding and EV ranking on joined signals.
5. Expand read-side IDOR / business-logic / diff / clone layers.

## Coordination note
Junie maintains `JUNIE_WORKLOG.md`; this file records Particle-1 handoffs.

### [2026-12-28] EchoSpider joinery + Docker reliability upgrades
- Fast probe now crawls front-end links, follows admin-discovered pages, supports
  all non-admin roles, extracts localized script nonces, and uses fuzzy action
  matching.
- Added Docker health check + lab auto-restart; failed activations are no longer
  marked processed.
- Rewrote fast batch bookmark flow: success-only processed keys, failures tracked
  separately for retry.
- Fixture revalidated: 1 label -> 1 joiner.

### [2026-12-28] Patchstack scope policy
- Added `cog7_seven/patchstack_scope.py` implementing Patchstack BBP scope
  eligibility rules and XP multiplier math.
- Added `tests/test_patchstack_scope.py` (11 passing).
- CSRF impact gate now explicitly rejects settings-change-only CSRF (the rule
  that rejected the two prior CSRF reports).
