# EchoGraph sandbox (Phase 2)

Sandbox only. The WordPress port binds to 127.0.0.1 and the
credentials in compose and seed.sh are disposable constants.
Never reuse them anywhere else, never expose this stack.

## Layout

- Dockerfile: WordPress PHP 8.3 Apache, uopz, PCOV, WP-CLI.
- docker-compose.yml: MariaDB plus WordPress, agent mounted as
  mu-plugin, one fixture variant mounted as a plugin.
- agent.php: instrumentation agent. Manifest driven, defensive,
  never alters arguments, returns, or control flow.
- mu-plugin/echograph-agent.php: loader, registers WordPress
  hooks on plugins_loaded.
- seed.sh: users per role, seed posts, watched options.
- state-hash.php: relevant-state canonical JSON plus SHA-256
  for snapshot restore verification.

## Run

From this directory:

    docker compose up -d --build
    docker compose exec wordpress eg-seed
    docker compose exec wordpress wp plugin list --allow-root
    docker compose exec wordpress wp eval-file /var/www/echograph/state-hash.php --allow-root

Doctor from the repo root, no Docker required to report:

    py -m wp_audit_harness.echograph doctor

## Manifest and events

Write one hypothesis manifest from hypotheses.json to
manifest.json beside this README and mount or copy it to
/var/www/echograph/manifest.json in the container. Events append
to /var/www/echograph/events.jsonl. Environment contract:
EG_MANIFEST, EG_EVENTS, EG_EXECUTION_ID, EG_STEP, EG_ACTOR,
EG_PLUGIN_PATH for PCOV scoping.

Agent failure modes are events, not silence: unreadable or
invalid manifest, missing uopz, hook registration failure, and
PCOV failure all emit agent_degraded. Echo sinks are observed
through an output buffer because echo is a language construct
and cannot be hooked. Coverage claims name the driver: PCOV is
line coverage only.

## Fixtures

Compose mounts eg-fixture-sqli-vuln by default. Change the mount
to another fixture directory to run that variant. One variant at
a time, never both members of a pair.
