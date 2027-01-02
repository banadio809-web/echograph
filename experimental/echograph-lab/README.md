# EchoGraph lab (retired Lab B) — experimental

> **S9: retired.** Lab A in [`runtime_lab/`](../../runtime_lab/README.md)
> (`runner.py`, MCP `wp_audit_runtime_lab_trace`) is the one authoritative
> lab. Nothing live launched this stack (no code invoked its compose
> variants), so it was retired here rather than digest-pinned.

## What this is

The former EchoGraph Phase-2 sandbox: `agent.php` instrumentation agent,
unpinned `wordpress:php8.3-apache` + `mariadb:11` compose stacks
(6 variants), `seed.sh`, `state-hash.php`. Kept for fixture archaeology
and re-running historical Phase 3-8 experiments by hand.

## Not a door

Do **not** run these compose files directly for new work, and do not add
features here. Direct `docker compose` use bypasses Lab A's digest
pinning, validation, and confirm gate. New runtime observation goes
through Lab A (MCP tool or `runtime_lab/run.sh` via the runner).

## Folded behaviours (former patch_*.py mutators, S9)

All four mutators were deleted; their transforms are recorded config:

| former patcher | folded into |
|---|---|
| patch_uopz_exit.py | `agent.php` `uopz_allow_exit(true)` in `eg_agent_start()` + `Dockerfile` `uopz.exit=1` conf.d |
| patch_dispatch_priority.py | dispatch observer at `-PHP_INT_MAX` in `agent.php` |
| patch_die_handler.py | `eg_agent_die_handler()` + `EG_DIE_HANDLER_MODE=exit/record` env (compose, default `exit`), recorded per `wp_die` event. PHASE7_FIX1 evidence folded into the handler/agent.php header comments |
| patch_state_replay.py | already landed in `wp_audit_harness/echograph/__main__.py` (`--state` on run/replay, contradiction invariant, minimized replay) |

## Run data (`data/`)

`data/` is gitignored and **untracked** (S9): `events.jsonl`,
`ledger.jsonl`, `manifest.json`, `state-hash.php` there are run outputs,
not fixtures — no test read the committed copies. Regenerate locally:
the compose stack mounts `./data` to `/var/www/echograph`;
`seed.sh` (mounted as `eg-seed`) seeds WP users/posts/options inside the
container, and a fresh run recreates `events.jsonl`/`ledger.jsonl` by
appending. Create the dir if missing (`mkdir -p data`) before `up`.

## Fixture paths

Compose mounts use `../../tests/fixtures/echograph/...` relative to this
directory's *original* home (`runtime_lab/echograph/`). From here that
resolves incorrectly — adjust to `../../../tests/` if you ever revive it
by hand. (Left as-is: archaeology, not a supported entry point.)
