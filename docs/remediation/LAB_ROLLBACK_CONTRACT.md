# Lab Rollback / Interactive Canary Contract (Phase 5 / W9)

Status: **Option B selected** — interactive canaries remain disabled by default; no concrete WordPress snapshot/restore provider is bundled.

## Default posture

- `EchoSpiderConfig.interact` defaults to `False` (`cog7_seven/echospider_pipeline.py`).
- `--interact` exists as an explicit operator flag, but it is **not an enable path by itself**.
- There is no silent fallback to interactive mode.

## Hard gates (fail-closed)

Before any plugin activation / canary interaction, the pipeline requires:

1. Explicit local snapshot and restore callbacks (`state_snapshot`, `state_restore`).
2. A state observation callback (`state_observe`) and a verified probe round-trip (`verify_round_trip`).
3. A snapshot object that binds `snapshot_id` and `state_hash`.
4. Isolation cleanup/restore on the configured baseline/target lab.

If any requirement is missing or verification fails, the run returns a blocked result (no interactive canary). This is enforced in `cog7_seven/echospider_pipeline.py`.

## What "not bundled" means

- No concrete WordPress DB/file snapshot-restore provider is shipped in this repo.
- Operators must supply a verified local provider through the Python API/config; the CLI does not auto-discover one.
- A quiet/blocked result never means safe.

## To reach Option A (future)

Bundle a concrete, disposable WordPress snapshot/restore provider (DB dump + file snapshot + restore) wired into the batch/pipeline, with round-trip verification receipts. Until then, Option B remains the contract.