# EchoGraph Phase 2 checklist

Objective: native sandbox and instrumentation agent. Phase gate:
single-genome execution deterministic across three fresh
sandboxes, reset and execution time measured and budgeted. That
gate is not yet met. It needs Docker runs.

- [~] EG-201 Docker sandbox image with PHP, MariaDB, WP-CLI,
      uopz, PCOV in runtime_lab/echograph/, plus doctor command.
      Code done, not yet built or verified under Docker.
- [~] EG-202 Seed and snapshot manager: deterministic seed spec,
      seed.sh, relevant-state hash, content-addressed snapshot
      identity and verification in Python. Database dump and
      restore transport still to wire in the Docker profile.
- [x] EG-203 PHP agent bootstrap and manifest loader: mu-plugin
      and auto_prepend paths, manifest validation, agent_degraded
      on failure. PHP not syntax checked where no php binary.
- [~] EG-204 uopz sink hooks for wpdb and internal sinks, echo
      through output buffer. Needs live sandbox verification
      that return behavior is unchanged.
- [~] EG-205 Storage observation for options and meta, write
      and read, container filtered by manifest.
- [~] EG-206 Dispatch observation for manifest hooks with
      concrete callbacks and priorities.
- [~] EG-207 PCOV coverage scoped by EG_PLUGIN_PATH, driver
      named in the coverage event.
- [x] EG-208 Event emitter with caps and redaction, Python and
      PHP sides. Oversized args truncated with marker, cookies
      and authorization never emitted.
- [x] EG-209 Crash and timeout isolation in the Python runner:
      status reported, snapshot restored every time, next
      execution proceeds. Sandbox-level restore still to wire.
- [ ] EG-210 Playground replay profile. Deferred.

Also fixed: compiler RuntimeWarning. Package init no longer
imports the compiler eagerly, compiler exports are lazy, and
python -m wp_audit_harness.echograph compile is the CLI.
