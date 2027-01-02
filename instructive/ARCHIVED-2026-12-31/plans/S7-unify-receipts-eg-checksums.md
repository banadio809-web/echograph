# S7 — Receipt unification: run_receipt.json is the only cross-stage chain

_Contract declaration (implemented; supersedes the exploratory plan in this file's history)._

## Contract

`run_receipt.json` is the ONLY cross-stage chain of record for a run. Its
`stage_chain` (schema 1.1.0, `wp_audit_harness/receipt_chain.py`) links each
stage entry to the previous entry by `prev_hash` and binds the stage's
output artifact digests (sha256 from the run manifest) plus an input digest
(previous entry's output digest, or the plugin identity for the first entry).

Per-cog hash chains (cog4 gates ledger, cog5 receipts, PHP-bridge receipts,
and the `receipt_chain` dict stamped on the pipeline summary/manifest) are
COG-LOCAL integrity records only. They detect tampering within one cog's own
output and make NO run-level claim. They are labelled `chain_scope:
"cog-local"` (components `cog4`/`cog5`). Cog-local integrity != cross-stage
integrity. Linking prev_hash across cog DBs was deliberately NOT done: the
receipt pins every stage's artifacts, which catches tampering across seams
without one shared ledger across SQLite DBs with different lifecycles.

## Chain rules

- One entry per stage execution, appended in execution order; history is
  never rewritten. Re-executing a stage appends a superseding entry
  (`note: supersedes_earlier_entry`).
- Entry `i` records `prev_hash == entry[i-1].hash`; the first entry's
  prev_hash is genesis (`0`*64) when the run started at cog1, or the chain
  origin is `mid_run:<stage>` when the receipt chain begins mid-run.
- `hash = sha256(canonical JSON of the entry without hash/recorded_at)`.
  recorded_at is excluded so identical runs via different entrypoints hash
  identically.
- Verification (`verify_chain` / `receipt_status` / `load_receipt_status`)
  recomputes every hash and prev_hash link and re-hashes every recorded
  artifact file. Statuses: `valid`, `valid_partial` (chain intact but does
  not cover cog1..cog6 — mid-run start or early stop, reported honestly,
  never upgraded), `broken` (first broken stage named in `broken_at`),
  `missing`, `not_checked`, `unknown` (historical rows with no receipt
  fields — dashboard trove only).
- Presence and verification are separate fields everywhere
  (`{present, verified, status, broken_at, chain_entries, reason}`).
  A present receipt is never inferred verified.

## Entry points (all write/maintain the receipt)

Fresh CLI/library runs, stage-API single stages, batch (per plugin),
stage-API batch, MCP (via stage API), and dashboard-triggered runs all go
through `_finalize_summary` / `build_run_receipt`, which maintains the
chain incrementally from the manifest. Resumed/stage executions extend,
never rewrite. A pre-existing receipt whose run_id differs from the
manifest is rejected before any append (fail-closed); a corrupt existing
receipt fails the append and is surfaced in-band
(`manifest.coverage.run_receipt_append.failed` + summary `receipt_error`).

Batch summaries are indexes, NOT chains of record: `batch.py` records link
each plugin to its receipt present/verified status, with aggregates under
`receipts: {present, verified, unverified, missing}` (same shape in
`stage_api.run_batch_audits`). Failed-plugin records show missing receipt,
never verified.

The dashboard (`control-panel/backend/app.py`) recomputes receipt status
from disk via `receipt_status_for` and stores it as a first-class field
(trove allowlist includes `run_receipt_status`). Historical trove rows
without the field render `unknown`, never verified. The dashboard no
longer treats the cog-local `receipt_chain.ok` (defaulting True) as run
verification. The CLI exit code likewise reflects the recomputed receipt
status when a receipt artifact is recorded, with the cog-local flag only
as fallback for mocked summaries.

## eg migration checksums

`wp_audit_harness/echograph/store.py:apply_migrations` stores a sha256
checksum per applied migration in `eg_schema_migration`
(`checksum`, `checksum_backfilled`). Verify-before-apply: on every open,
already-applied migrations are checked against current file bytes BEFORE
any new migration runs; a mismatch raises `MigrationChecksumError` (hard
failure, never auto-repair). Pre-existing rows without checksums are
stamped once with `checksum_backfilled=1` — honest labelling: they were
not checksummed at apply time. The control-DB migrations in
`storage_adr.py` already had checksums and are unchanged.

## Non-goals

Signing/anchoring, retrofitting cog-local chains, changing stage artifact
schemas, dashboard UI redesign beyond truthful labels.